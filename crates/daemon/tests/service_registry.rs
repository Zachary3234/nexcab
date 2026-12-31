//! Integration tests for local service registry behavior.

use std::fs;
use std::path::Path;
use std::sync::{Arc, Barrier};
use std::thread;

use nexcab_core::{
    EndpointType as CoreEndpointType, RouteSnapshot, ServiceEntry, ServiceGroup, Upstream,
    Visibility as CoreVisibility,
};
#[cfg(unix)]
use nexcab_daemon::admin::AdminServer;
use nexcab_daemon::runtime::DaemonRuntime;
use nexcab_daemon::services::{
    NotificationOutcome, RouteChangeConsumer, RouteChangeKind, ServiceError, ServiceRegistry,
    parse_service_group,
};
#[cfg(unix)]
use nexcab_platform::{AdminEndpoint, IpcStream};
use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminResponse, AdminResponseBody, ServiceEndpointType,
    ServiceEntryView, ServiceGroupView, ServiceHealthCheck, ServiceVisibility, encode_response,
};
#[cfg(unix)]
use nexcab_protocol::admin::{AdminRequest, AdminRequestBody, decode_response, encode_request};
use nexcab_protocol::frame::MAX_ADMIN_FRAME_BYTES;
#[cfg(unix)]
use nexcab_protocol::frame::{read_frame, write_frame};
use nexcab_protocol::message::DirectoryUpdate;
use rusqlite::Connection;

#[path = "common/ports.rs"]
mod ports;
use ports::free_port;

/// Writes an isolated new-schema config so parallel tests never bind the
/// default fixed node or gateway ports.
fn write_isolated_daemon_config(home: &Path) {
    nexcab_platform::ensure_directory(home, nexcab_platform::DirectoryPolicy::OwnerOnly)
        .expect("private home");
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

const WEB: &str = r#"
name = "Web"
visibility = "shared"
enabled = true

[health_check]
type = "http"
path = "/health"

[[entries]]
id = "api"
name = "Web API"
endpoint_type = "http_path"
endpoint = "/web/"
upstream = "http://127.0.0.1:8080/v1/"
visibility = "local"
auth = true
"#;

const WEB_UPDATED: &str = r#"
name = "Web Updated"
visibility = "local"

[[entries]]
id = "api"
name = "Web API v2"
endpoint_type = "http_path"
endpoint = "/web2/"
upstream = "http://127.0.0.1:8081/"
"#;

const OTHER: &str = r#"
name = "Other"

[[entries]]
id = "other"
endpoint_type = "http_path"
endpoint = "/other/"
upstream = "127.0.0.1:9090"
"#;

const SSH: &str = r#"
name = "SSH"

[[entries]]
id = "ssh"
endpoint_type = "tcp_port"
upstream = "127.0.0.1:22"
"#;

fn open_registry(
    label: &str,
    capacity: usize,
) -> (tempfile::TempDir, ServiceRegistry, RouteChangeConsumer) {
    let temp = tempfile::tempdir().expect("temp directory");
    let services_dir = temp.path().join(label);
    fs::create_dir(&services_dir).expect("create services directory");
    let (registry, receiver) =
        ServiceRegistry::open(&services_dir, capacity).expect("open registry");
    (temp, registry, receiver)
}

fn drain_versions(consumer: &RouteChangeConsumer) -> Vec<u64> {
    let mut versions = Vec::new();
    while let Some(notification) = consumer.try_recv() {
        versions.push(notification.version());
    }
    versions
}

fn drain_kinds(consumer: &RouteChangeConsumer) -> Vec<RouteChangeKind> {
    let mut kinds = Vec::new();
    while let Some(notification) = consumer.try_recv() {
        kinds.push(notification.kind);
    }
    kinds
}

#[test]
fn toml_import_crud_and_immediate_snapshot_queries() {
    let (_temp, registry, receiver) = open_registry("services", 16);
    let initial = registry.current_snapshot();
    assert_eq!(initial.version(), 0);
    assert!(initial.groups().is_empty());

    let added = registry.add_group("web", WEB).expect("add web");
    assert_eq!(added.snapshot_version, 1);
    assert_eq!(added.notification, NotificationOutcome::Enqueued);
    let first = registry.current_snapshot();
    assert_eq!(first.version(), 1);
    let web = first.group("web").expect("group visible immediately");
    assert_eq!(web.name, "Web");
    assert_eq!(web.visibility, nexcab_core::Visibility::Shared);
    assert!(web.enabled);
    assert_eq!(web.entries.len(), 1);
    let api = &web.entries[0];
    assert_eq!(api.entry_id, "api");
    assert_eq!(api.name, "Web API");
    assert_eq!(api.endpoint.as_deref(), Some("/web/"));
    assert_eq!(api.upstream.display(), "http://127.0.0.1:8080/v1/");
    assert_eq!(api.upstream.path(), Some("/v1/"));
    assert_eq!(
        api.effective_visibility(web),
        nexcab_core::Visibility::Local
    );
    assert!(api.auth);
    let matched = first.match_http("/web/models?x=1").expect("route match");
    assert_eq!(matched.entry.entry_id, "api");
    assert_eq!(matched.group.group_id, "web");
    assert!(matched.is_prefix);

    let persisted = fs::read_to_string(registry.services_dir().join("web.toml"))
        .expect("persisted service file");
    assert_eq!(persisted, WEB);

    let second = registry.add_group("other", OTHER).expect("add other");
    assert_eq!(second.snapshot_version, 2);
    assert!(registry.current_snapshot().group("other").is_some());
    assert_eq!(registry.current_snapshot().version(), 2);

    let updated = registry
        .update_group("web", WEB_UPDATED)
        .expect("update web");
    assert_eq!(updated.snapshot_version, 3);
    let third = registry.current_snapshot();
    assert_eq!(third.version(), 3);
    let web = third.group("web").expect("updated group visible");
    assert_eq!(web.name, "Web Updated");
    assert_eq!(web.entries[0].endpoint.as_deref(), Some("/web2/"));
    assert!(third.match_http("/web/models").is_none());
    assert!(third.match_http("/web2/models").is_some());
    // The previously captured snapshot remains immutable and unchanged.
    assert_eq!(initial.version(), 0);
    assert!(initial.groups().is_empty());
    assert_eq!(first.version(), 1);
    assert_eq!(
        first.group("web").expect("old snapshot").entries[0]
            .endpoint
            .as_deref(),
        Some("/web/")
    );
    assert!(first.match_http("/web/models").is_some());

    let tcp_added = registry.add_group("ssh", SSH).expect("add ssh");
    assert_eq!(tcp_added.snapshot_version, 4);
    assert!(registry.current_snapshot().group("ssh").is_some());

    let removed = registry.remove_group("other").expect("remove other");
    assert_eq!(removed.snapshot_version, 5);
    let final_snapshot = registry.current_snapshot();
    assert_eq!(final_snapshot.version(), 5);
    assert!(final_snapshot.group("other").is_none());
    assert!(!registry.services_dir().join("other.toml").exists());
    assert!(final_snapshot.group("web").is_some());

    let versions: Vec<u64> = drain_versions(&receiver);
    assert_eq!(versions, vec![1, 2, 3, 4, 5]);
    let kinds: Vec<RouteChangeKind> = drain_kinds(&receiver);
    assert!(kinds.is_empty());
}

#[test]
fn notifications_are_sent_after_publication_and_keep_snapshot_order() {
    let (_temp, registry, receiver) = open_registry("services", 8);
    registry.add_group("web", WEB).expect("add web");
    registry.add_group("other", OTHER).expect("add other");
    let first = receiver.try_recv().expect("first notification");
    assert_eq!(first.kind, RouteChangeKind::Add);
    assert_eq!(first.group_id.as_deref(), Some("web"));
    assert_eq!(first.version(), 1);
    assert!(first.snapshot.group("web").is_some());
    assert!(first.snapshot.group("other").is_none());
    assert!(registry.current_snapshot().group("other").is_some());

    let second = receiver.try_recv().expect("second notification");
    assert_eq!(second.group_id.as_deref(), Some("other"));
    assert_eq!(second.version(), 2);
    assert_eq!(second.snapshot.group("web").expect("web").name, "Web");
    assert_eq!(registry.snapshot_version(), 2);
    assert!(receiver.try_recv().is_none());
}

#[test]
fn duplicate_conflict_and_invalid_config_leave_state_and_files_unchanged() {
    let (_temp, registry, _receiver) = open_registry("services", 8);
    registry.add_group("web", WEB).expect("add web");
    registry.add_group("other", OTHER).expect("add other");
    let baseline = registry.current_snapshot();
    let web_file_before =
        fs::read_to_string(registry.services_dir().join("web.toml")).expect("read web file");

    let loose = registry.services_dir().join("loose.toml");
    fs::write(&loose, WEB_UPDATED).expect("external file");
    let error = registry.add_group("loose", SSH).expect_err("unloaded file");
    assert!(matches!(error, ServiceError::GroupExists { .. }));
    assert_eq!(
        fs::read_to_string(&loose).expect("preserved file"),
        WEB_UPDATED
    );
    fs::remove_file(loose).expect("remove external fixture");

    let duplicate_entry = r#"
[[entries]]
id = "api"
endpoint_type = "http_path"
endpoint = "/duplicate/"
upstream = "127.0.0.1:8080"
"#;
    let error = registry
        .add_group("dup", duplicate_entry)
        .expect_err("duplicate entry id");
    assert!(matches!(error, ServiceError::Conflict { .. }));
    assert!(!registry.services_dir().join("dup.toml").exists());

    for endpoint in ["/web/models", "/other/sub/", "/web/", "/other/"] {
        let content = format!(
            "[[entries]]\nid = \"conflict-{endpoint}\"\nendpoint_type = \"http_path\"\nendpoint = \"{endpoint}\"\nupstream = \"127.0.0.1:8080\"\n"
        );
        let error = registry
            .add_group("conflict", &content)
            .expect_err("endpoint conflict");
        assert!(
            matches!(error, ServiceError::Conflict { .. }),
            "unexpected error for {endpoint}: {error:?}"
        );
        assert!(!registry.services_dir().join("conflict.toml").exists());
    }

    let conflict_update = r#"
[[entries]]
id = "other"
endpoint_type = "http_path"
endpoint = "/other/"
upstream = "127.0.0.1:9999"
"#;
    let error = registry
        .add_group("web", conflict_update)
        .expect_err("conflicting replacement");
    assert!(matches!(error, ServiceError::Conflict { .. }));
    let error = registry
        .update_group("web", conflict_update)
        .expect_err("conflicting update");
    assert!(matches!(error, ServiceError::Conflict { .. }));

    let invalid_cases = [
        "entries = [",
        "unknown = 1\nentries = []",
        "name = 1\nentries = []",
        "entries = []",
        "[[entries]]\nid = \"x\"\nendpoint_type = \"http_path\"\nupstream = \"127.0.0.1:80\"\n",
        "[[entries]]\nid = \"x\"\nendpoint_type = \"http_path\"\nendpoint = \"/x/\"\nupstream = \"127.0.0.1:0\"\n",
        "[[entries]]\nid = \"x\"\nendpoint_type = \"tcp_port\"\nendpoint = \"/x/\"\nupstream = \"127.0.0.1:22\"\n",
        "[[entries]]\nid = \"x\"\nendpoint_type = \"tcp_port\"\nupstream = \"192.168.1.2:22\"\n",
        "[[entries]]\nid = \"x\"\nendpoint_type = \"http_path\"\nendpoint = \"/x/\"\nupstream = \"http://127.0.0.1:80/x?query=1\"\n",
    ];
    for content in invalid_cases {
        assert!(registry.add_group("invalid", content).is_err());
        assert!(registry.add_group("../escape", content).is_err());
        assert!(registry.add_group("web", content).is_err());
        assert!(registry.update_group("web", content).is_err());
        assert!(!registry.services_dir().join("invalid.toml").exists());
    }

    let error = registry.remove_group("missing").expect_err("missing group");
    assert!(matches!(error, ServiceError::NotFound { .. }));
    let error = registry
        .update_group("missing", WEB)
        .expect_err("missing group update");
    assert!(matches!(error, ServiceError::NotFound { .. }));

    let after = registry.current_snapshot();
    assert!(Arc::ptr_eq(&baseline, &after));
    assert_eq!(registry.snapshot_version(), 2);
    assert_eq!(
        fs::read_to_string(registry.services_dir().join("web.toml")).expect("read web file"),
        web_file_before
    );
    assert_eq!(
        fs::read_to_string(registry.services_dir().join("other.toml")).expect("read other file"),
        OTHER
    );
}

#[test]
fn reload_applies_valid_external_edits_and_preserves_old_on_failure() {
    let (_temp, registry, _receiver) = open_registry("services", 8);
    registry.add_group("web", WEB).expect("add web");
    let path = registry.services_dir().join("web.toml");
    fs::write(&path, WEB_UPDATED).expect("external valid edit");

    let reloaded = registry.reload().expect("reload valid edit");
    assert_eq!(reloaded.snapshot_version, 2);
    assert_eq!(reloaded.notification, NotificationOutcome::Enqueued);
    let snapshot = registry.current_snapshot();
    assert_eq!(snapshot.version(), 2);
    assert_eq!(snapshot.group("web").expect("web").name, "Web Updated");
    assert!(snapshot.match_http("/web2/x").is_some());
    assert!(snapshot.match_http("/web/x").is_none());

    let before_failure = registry.current_snapshot();
    fs::write(&path, "entries = [").expect("external invalid edit");
    let error = registry.reload().expect_err("invalid reload");
    assert!(matches!(error, ServiceError::Parse { .. }));
    let after_failure = registry.current_snapshot();
    assert!(Arc::ptr_eq(&before_failure, &after_failure));
    assert_eq!(registry.snapshot_version(), 2);
    assert_eq!(
        after_failure.group("web").expect("old web").name,
        "Web Updated"
    );
    assert_eq!(
        fs::read_to_string(&path).expect("invalid file remains"),
        "entries = ["
    );

    fs::write(&path, WEB_UPDATED).expect("restore valid web before conflict reload");
    let conflicting_other = r#"
[[entries]]
id = "other"
endpoint_type = "http_path"
endpoint = "/web2/sub/"
upstream = "127.0.0.1:9090"
"#;
    fs::write(
        registry.services_dir().join("other.toml"),
        conflicting_other,
    )
    .expect("external conflicting file");
    let error = registry.reload().expect_err("conflicting reload");
    assert!(matches!(error, ServiceError::Conflict { .. }));
    assert!(Arc::ptr_eq(&before_failure, &registry.current_snapshot()));
    assert_eq!(registry.snapshot_version(), 2);

    fs::remove_file(registry.services_dir().join("other.toml")).expect("remove conflicting file");
    fs::write(&path, WEB).expect("restore valid file");
    let reloaded_again = registry.reload().expect("reload valid again");
    assert_eq!(reloaded_again.snapshot_version, 3);
    assert_eq!(
        registry.current_snapshot().group("web").expect("web").name,
        "Web"
    );
}

#[test]
fn restart_restores_groups_routes_and_persistent_files() {
    let temp = tempfile::tempdir().expect("temp directory");
    let services_dir = temp.path().join("services");
    fs::create_dir(&services_dir).expect("create services directory");

    {
        let (registry, _receiver) = ServiceRegistry::open(&services_dir, 8).expect("open registry");
        assert_eq!(
            registry
                .add_group("web", WEB)
                .expect("add web")
                .snapshot_version,
            1
        );
        assert_eq!(
            registry
                .add_group("ssh", SSH)
                .expect("add ssh")
                .snapshot_version,
            2
        );
    }

    let (restored, _receiver) = ServiceRegistry::open(&services_dir, 8).expect("reopen registry");
    let snapshot = restored.current_snapshot();
    assert_eq!(snapshot.version(), 0);
    assert_eq!(snapshot.groups().len(), 2);
    assert_eq!(snapshot.group("web").expect("web").name, "Web");
    assert_eq!(
        snapshot.group("ssh").expect("ssh").entries[0].entry_id,
        "ssh"
    );
    let matched = snapshot
        .match_http("/web/v1/models")
        .expect("restored route");
    assert_eq!(matched.entry.entry_id, "api");
    assert_eq!(
        restored
            .add_group("other", OTHER)
            .expect("add after restart")
            .snapshot_version,
        1
    );
    assert!(restored.current_snapshot().group("other").is_some());
}

#[test]
fn startup_rejects_invalid_service_files_without_modifying_them() {
    let temp = tempfile::tempdir().expect("temp directory");
    let services_dir = temp.path().join("services");
    fs::create_dir(&services_dir).expect("create services dir");
    let path = services_dir.join("bad.toml");
    fs::write(&path, "entries = [").expect("write invalid file");
    let error = ServiceRegistry::open(&services_dir, 8).expect_err("startup must fail");
    assert!(matches!(error, ServiceError::Parse { .. }));
    assert_eq!(
        fs::read_to_string(&path).expect("file unchanged"),
        "entries = ["
    );

    let conflict_a = services_dir.join("a.toml");
    let conflict_b = services_dir.join("b.toml");
    fs::write(&conflict_a, WEB).expect("write a");
    fs::write(&conflict_b, OTHER).expect("write b");
    fs::remove_file(&path).expect("remove bad file");
    fs::write(
        &conflict_b,
        r#"
[[entries]]
id = "api-conflict"
endpoint_type = "http_path"
endpoint = "/web/models"
upstream = "127.0.0.1:9090"
"#,
    )
    .expect("write conflicting b");
    let error = ServiceRegistry::open(&services_dir, 8).expect_err("conflicting startup fails");
    assert!(matches!(error, ServiceError::Conflict { .. }));
    assert_eq!(fs::read_to_string(&conflict_a).expect("a unchanged"), WEB);
    assert!(
        fs::read_to_string(&conflict_b)
            .expect("b unchanged")
            .contains("/web/models")
    );
}

#[test]
fn forwarding_route_lookup_never_queries_sqlite() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home_path = temp.path().join("home");
    write_isolated_daemon_config(&home_path);
    let mut runtime = DaemonRuntime::initialize(Some(&home_path)).expect("initialize runtime");
    let registry = runtime.services();
    let database_path = home_path.join("data").join("nexcab.sqlite");
    assert!(database_path.is_file());

    let change = registry.add_group("web", WEB).expect("add web");
    assert_eq!(change.snapshot_version, 1);
    let snapshot = registry.current_snapshot();
    let matched = snapshot
        .match_http("/web/v1/models?k=1")
        .expect("route match");
    assert_eq!(matched.entry.entry_id, "api");
    assert_eq!(
        matched.entry.upstream.display(),
        "http://127.0.0.1:8080/v1/"
    );

    // Close SQLite, then remove the database file. The immutable in-memory
    // route snapshot must still serve route lookups without any SQLite access.
    runtime.shutdown().expect("shutdown runtime closes SQLite");
    fs::remove_file(&database_path).expect("remove SQLite database");
    assert!(!database_path.exists());
    assert_eq!(registry.snapshot_version(), 1);
    let snapshot_without_sqlite = registry.current_snapshot();
    let matched = snapshot_without_sqlite
        .match_http("/web/v1/models")
        .expect("route match without SQLite");
    assert_eq!(matched.group.group_id, "web");
    assert_eq!(matched.entry.entry_id, "api");
    assert_eq!(matched.entry.upstream.port(), 8080);
}

#[test]
fn concurrent_adds_to_the_same_group_publish_two_complete_versions() {
    let (_temp, registry, receiver) = open_registry("services", 8);
    let barrier = Barrier::new(2);
    let (left, right) = thread::scope(|scope| {
        let left = scope.spawn(|| {
            barrier.wait();
            registry.add_group("web", WEB).expect("add first input")
        });
        barrier.wait();
        let right = registry.add_group("web", OTHER).expect("add second input");
        (left.join().expect("writer"), right)
    });
    let (initial, last) = match (left.snapshot_version, right.snapshot_version) {
        (1, 2) => (WEB, OTHER),
        (2, 1) => (OTHER, WEB),
        versions => panic!("unexpected committed versions {versions:?}"),
    };
    for (version, kind, content) in [
        (1, RouteChangeKind::Add, initial),
        (2, RouteChangeKind::Update, last),
    ] {
        let event = receiver.try_recv().expect("commit notification");
        assert_eq!((event.version(), event.kind), (version, kind));
        assert_eq!(event.group_id.as_deref(), Some("web"));
        assert_eq!(
            event.snapshot.groups(),
            &[parse_service_group("web", content).expect("expected group")]
        );
    }
    assert!(receiver.try_recv().is_none());
    assert_eq!(registry.current_snapshot().version(), 2);
    assert_eq!(
        fs::read_to_string(registry.services_dir().join("web.toml")).expect("authoritative file"),
        last
    );
}

#[test]
fn concurrent_commits_are_serialized_and_conflicts_advance_version_once() {
    let (_temp, registry, receiver) = open_registry("services", 16);
    let registry = Arc::new(registry);

    let barrier = Arc::new(Barrier::new(2));
    let (left, right) = thread::scope(|scope| {
        let left_registry = Arc::clone(&registry);
        let left_barrier = Arc::clone(&barrier);
        let left = scope.spawn(move || {
            left_barrier.wait();
            left_registry.add_group("web", WEB)
        });
        let right_registry = Arc::clone(&registry);
        let right_barrier = Arc::clone(&barrier);
        let right = scope.spawn(move || {
            right_barrier.wait();
            right_registry.add_group("other", OTHER)
        });
        (
            left.join().expect("left thread"),
            right.join().expect("right thread"),
        )
    });
    let left = left.expect("add web");
    let right = right.expect("add other");
    let mut versions = vec![left.snapshot_version, right.snapshot_version];
    versions.sort_unstable();
    assert_eq!(versions, vec![1, 2]);
    let snapshot = registry.current_snapshot();
    assert_eq!(snapshot.version(), 2);
    assert!(snapshot.group("web").is_some());
    assert!(snapshot.group("other").is_some());
    let notification_versions: Vec<u64> = drain_versions(&receiver);
    assert_eq!(notification_versions.len(), 2);

    let conflict_content = r#"
[[entries]]
id = "race-entry"
endpoint_type = "http_path"
endpoint = "/race/"
upstream = "127.0.0.1:8080"
"#;
    let barrier = Arc::new(Barrier::new(2));
    let (left, right) = thread::scope(|scope| {
        let left_registry = Arc::clone(&registry);
        let left_barrier = Arc::clone(&barrier);
        let left = scope.spawn(move || {
            left_barrier.wait();
            left_registry.add_group("race-a", conflict_content)
        });
        let right_registry = Arc::clone(&registry);
        let right_barrier = Arc::clone(&barrier);
        let right = scope.spawn(move || {
            right_barrier.wait();
            right_registry.add_group("race-b", conflict_content)
        });
        (
            left.join().expect("left race thread"),
            right.join().expect("right race thread"),
        )
    });
    let successes = [left, right]
        .into_iter()
        .filter(|result| result.is_ok())
        .count();
    assert_eq!(successes, 1, "exactly one conflicting commit may succeed");
    assert_eq!(registry.snapshot_version(), 3);
    let snapshot = registry.current_snapshot();
    let race_groups: Vec<&str> = snapshot
        .groups()
        .iter()
        .filter(|group| group.group_id.starts_with("race-"))
        .map(|group| group.group_id.as_str())
        .collect();
    assert_eq!(race_groups.len(), 1);
    let loser = if race_groups[0] == "race-a" {
        "race-b"
    } else {
        "race-a"
    };
    assert!(
        !registry
            .services_dir()
            .join(format!("{loser}.toml"))
            .exists()
    );
    assert!(
        registry
            .services_dir()
            .join(format!("{}.toml", race_groups[0]))
            .exists()
    );
    let remaining: Vec<u64> = drain_versions(&receiver);
    assert_eq!(remaining, vec![3]);
}

#[test]
fn queue_full_and_closed_receiver_are_observable_without_rollback() {
    let (_temp, registry, receiver) = open_registry("services", 1);
    let first = registry.add_group("web", WEB).expect("first add");
    assert_eq!(first.notification, NotificationOutcome::Enqueued);
    let second = registry.add_group("other", OTHER).expect("second add");
    assert_eq!(second.snapshot_version, 2);
    assert_eq!(second.notification, NotificationOutcome::QueueFull);
    let current = registry.current_snapshot();
    assert_eq!(current.version(), 2);
    assert!(current.group("web").is_some());
    assert!(current.group("other").is_some());
    let queued = receiver.try_recv().expect("first notification queued");
    assert_eq!(queued.version(), 1);

    let third = registry.set_enabled("web", false).expect("disable web");
    assert_eq!(third.snapshot_version, 3);
    assert_eq!(third.notification, NotificationOutcome::Enqueued);
    assert!(
        !registry
            .current_snapshot()
            .group("web")
            .expect("web")
            .enabled
    );
    assert!(
        registry.current_snapshot().match_http("/web/x").is_none(),
        "disabled group must not route"
    );

    drop(receiver);
    let fourth = registry.set_enabled("web", true).expect("enable web");
    assert_eq!(fourth.snapshot_version, 4);
    assert_eq!(fourth.notification, NotificationOutcome::ReceiverClosed);
    assert!(
        registry
            .current_snapshot()
            .group("web")
            .expect("web")
            .enabled
    );
    assert!(registry.current_snapshot().match_http("/web/x").is_some());
}

#[cfg(unix)]
#[test]
fn real_persistence_failure_preserves_old_file_snapshot_and_version() {
    use std::os::unix::fs::PermissionsExt;

    // Root bypasses directory permissions, so this deterministic failure test
    // applies to the normal non-root test runner.
    if unsafe { libc::geteuid() } == 0 {
        return;
    }

    let (_temp, registry, _receiver) = open_registry("services", 8);
    registry.add_group("web", WEB).expect("add web");
    let path = registry.services_dir().join("web.toml");
    let before_snapshot = registry.current_snapshot();
    let before_file = fs::read_to_string(&path).expect("read before");

    fs::set_permissions(registry.services_dir(), fs::Permissions::from_mode(0o500))
        .expect("make services directory read-only");
    let update_result = registry.update_group("web", WEB_UPDATED);
    let add_result = registry.add_group("other", OTHER);
    fs::set_permissions(registry.services_dir(), fs::Permissions::from_mode(0o700))
        .expect("restore services directory permissions");

    let update_error = update_result.expect_err("update must fail on read-only directory");
    assert!(matches!(update_error, ServiceError::CommitFailed { .. }));
    let add_error = add_result.expect_err("add must fail on read-only directory");
    assert!(matches!(add_error, ServiceError::CommitFailed { .. }));

    let after_snapshot = registry.current_snapshot();
    assert!(Arc::ptr_eq(&before_snapshot, &after_snapshot));
    assert_eq!(registry.snapshot_version(), 1);
    assert_eq!(
        fs::read_to_string(&path).expect("old file intact"),
        before_file
    );
    assert!(!registry.services_dir().join("other.toml").exists());
    assert_no_temp_files(registry.services_dir());

    let updated = registry
        .update_group("web", WEB_UPDATED)
        .expect("update after restoring permissions");
    assert_eq!(updated.snapshot_version, 2);
    assert_eq!(
        registry.current_snapshot().group("web").expect("web").name,
        "Web Updated"
    );
}

#[test]
fn sqlite_directory_commit_failure_is_isolated_from_service_snapshot() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home_path = temp.path().join("home");
    write_isolated_daemon_config(&home_path);
    let mut runtime = DaemonRuntime::initialize(Some(&home_path)).expect("initialize runtime");
    let registry = runtime.services();
    assert_eq!(
        registry
            .add_group("web", WEB)
            .expect("add web")
            .snapshot_version,
        1
    );
    let database_path = home_path.join("data").join("nexcab.sqlite");

    // Make the next SQLite directory snapshot commit fail through a trigger on
    // the already-opened store (matching the write-failure fixture).
    {
        let connection = Connection::open(&database_path).expect("open raw database");
        connection
            .execute_batch(
                "CREATE TRIGGER fail_directory_snapshot_write
                 BEFORE INSERT ON directory_snapshots
                 BEGIN
                     SELECT RAISE(ABORT, 'injected directory write failure');
                 END;",
            )
            .expect("create failing trigger");
    }

    let update = DirectoryUpdate {
        node_id: "a".repeat(64),
        node_name: "peer".to_owned(),
        grant_id: None,
        version: 1,
        entries: Vec::new(),
    };
    let directory_error = runtime
        .store_mut()
        .expect("open store")
        .replace_snapshot(&update)
        .expect_err("directory snapshot commit must fail");
    assert!(directory_error.to_string().contains("directory store"));
    assert!(
        runtime
            .store()
            .expect("open store")
            .load_all()
            .expect("load snapshots")
            .is_empty(),
        "failed SQLite commit must leave stored snapshots unchanged"
    );

    // The local service registry is independent of SQLite: its in-memory
    // snapshot remains queryable and new TOML commits still publish normally.
    let before_service_commit = registry.current_snapshot();
    assert_eq!(before_service_commit.version(), 1);
    assert!(before_service_commit.group("web").is_some());
    assert!(before_service_commit.match_http("/web/x").is_some());
    let added = registry.add_group("other", OTHER).expect("add other");
    assert_eq!(added.snapshot_version, 2);
    assert_eq!(added.notification, NotificationOutcome::Enqueued);
    let after_service_commit = registry.current_snapshot();
    assert_eq!(after_service_commit.version(), 2);
    assert!(after_service_commit.group("other").is_some());
    assert!(after_service_commit.match_http("/other/x").is_some());
    assert_eq!(
        registry
            .current_snapshot()
            .group("web")
            .expect("web")
            .entries[0]
            .entry_id,
        "api"
    );

    {
        let connection = Connection::open(&database_path).expect("open raw database");
        connection
            .execute_batch("DROP TRIGGER fail_directory_snapshot_write;")
            .expect("drop failing trigger");
    }
    runtime.shutdown().expect("shutdown runtime");

    let mut reopened = DaemonRuntime::initialize(Some(&home_path)).expect("reinitialize runtime");
    let restored = reopened.services().current_snapshot();
    assert_eq!(restored.version(), 0);
    assert!(restored.group("web").is_some());
    assert!(restored.group("other").is_some());
    reopened.shutdown().expect("shutdown reopened runtime");
}

// --- Regression helpers and tests ---

fn protocol_visibility(visibility: CoreVisibility) -> ServiceVisibility {
    match visibility {
        CoreVisibility::Local => ServiceVisibility::Local,
        CoreVisibility::Shared => ServiceVisibility::Shared,
    }
}

fn protocol_group_view(group: &ServiceGroup) -> ServiceGroupView {
    ServiceGroupView {
        group_id: group.group_id.clone(),
        name: group.name.clone(),
        visibility: protocol_visibility(group.visibility),
        enabled: group.enabled,
        health_check: group
            .health_check
            .as_ref()
            .map(|health_check| match health_check {
                nexcab_core::HealthCheck::Http { path } => {
                    ServiceHealthCheck::Http { path: path.clone() }
                }
                nexcab_core::HealthCheck::Tcp { port, payload } => ServiceHealthCheck::Tcp {
                    port: *port,
                    payload: payload.clone(),
                },
            }),
        entries: group
            .entries
            .iter()
            .map(|entry| ServiceEntryView {
                entry_id: entry.entry_id.clone(),
                name: entry.name.clone(),
                endpoint_type: match entry.endpoint_type {
                    CoreEndpointType::HttpPath => ServiceEndpointType::HttpPath,
                    CoreEndpointType::TcpPort => ServiceEndpointType::TcpPort,
                },
                endpoint: entry.endpoint.clone(),
                upstream: entry.upstream.display().to_owned(),
                visibility: protocol_visibility(entry.effective_visibility(group)),
                auth: entry.auth,
                health_check: entry.effective_health_check(group).map(|health_check| {
                    match health_check {
                        nexcab_core::HealthCheck::Http { path } => {
                            ServiceHealthCheck::Http { path: path.clone() }
                        }
                        nexcab_core::HealthCheck::Tcp { port, payload } => {
                            ServiceHealthCheck::Tcp {
                                port: *port,
                                payload: payload.clone(),
                            }
                        }
                    }
                }),
            })
            .collect(),
    }
}

fn encoded_list_len(snapshot: &RouteSnapshot) -> usize {
    let response = AdminResponse {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminResponseBody::ServiceList {
            snapshot_version: snapshot.version(),
            groups: snapshot.groups().iter().map(protocol_group_view).collect(),
        },
    };
    encode_response(&response).expect("encode list").len()
}

fn encoded_show_len(snapshot: &RouteSnapshot, group_id: &str) -> usize {
    let response = AdminResponse {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminResponseBody::ServiceShow {
            snapshot_version: snapshot.version(),
            group: protocol_group_view(snapshot.group(group_id).expect("group")),
        },
    };
    encode_response(&response).expect("encode show").len()
}

fn assert_no_temp_files(directory: &std::path::Path) {
    for entry in fs::read_dir(directory).expect("read services directory") {
        let entry = entry.expect("directory entry");
        let name = entry.file_name();
        let name = name.to_string_lossy();
        assert!(
            !name.starts_with(".nexcab-tmp-") && !name.ends_with(".tmp"),
            "unexpected temp file left behind: {name}"
        );
    }
}

fn boundary_group_toml(group_id: &str, total: usize, last_extra: usize) -> String {
    let mut content = "name = \"Boundary\"\n".to_owned();
    for index in 0..total {
        let endpoint = if index + 1 == total {
            format!("/{group_id}/{index}/{}", "x".repeat(290 + last_extra))
        } else {
            format!("/{group_id}/{index}")
        };
        content.push_str(&format!(
            "[[entries]]\nid = \"{group_id}-entry-{index}\"\nname = \"name-{index}\"\nendpoint_type = \"http_path\"\nendpoint = \"{endpoint}\"\nupstream = \"http://127.0.0.1:8080/\"\n"
        ));
    }
    content
}

fn boundary_group_model(group_id: &str, total: usize, last_extra: usize) -> ServiceGroup {
    let upstream = Upstream::parse(
        "http://127.0.0.1:8080/",
        CoreEndpointType::HttpPath,
        "entry",
    )
    .expect("valid upstream");
    let mut entries = Vec::with_capacity(total);
    for index in 0..total {
        let endpoint = if index + 1 == total {
            format!("/{group_id}/{index}/{}", "x".repeat(290 + last_extra))
        } else {
            format!("/{group_id}/{index}")
        };
        entries.push(ServiceEntry {
            ws: None,
            entry_id: format!("{group_id}-entry-{index}"),
            name: format!("name-{index}"),
            endpoint_type: CoreEndpointType::HttpPath,
            endpoint: Some(endpoint),
            upstream: upstream.clone(),
            visibility: None,
            auth: false,
            health_check: None,
        });
    }
    ServiceGroup {
        group_id: group_id.to_owned(),
        name: "Boundary".to_owned(),
        visibility: CoreVisibility::Local,
        enabled: true,
        health_check: None,
        entries,
    }
}

fn find_boundary_toml(
    group_id: &str,
    target: usize,
    measure: impl Fn(&RouteSnapshot) -> usize,
) -> String {
    let mut total = 1usize;
    loop {
        let group = boundary_group_model(group_id, total, 0);
        let snapshot = RouteSnapshot::build(1, vec![group]).expect("valid boundary snapshot");
        let size = measure(&snapshot);
        assert!(size <= target, "baseline overshot target");
        let next_group = boundary_group_model(group_id, total + 1, 0);
        let next_snapshot = RouteSnapshot::build(1, vec![next_group]).expect("valid next");
        if measure(&next_snapshot) > target {
            let extra = target - size;
            let candidate = boundary_group_toml(group_id, total, extra);
            let candidate_group =
                parse_service_group(group_id, &candidate).expect("parse candidate");
            let candidate_snapshot =
                RouteSnapshot::build(1, vec![candidate_group]).expect("valid candidate");
            assert_eq!(measure(&candidate_snapshot), target);
            return candidate;
        }
        total += 1;
    }
}

fn r01_single_group_toml() -> String {
    let mut content = "name = \"Web\"\nvisibility = \"shared\"\n".to_owned();
    for index in 0..180 {
        let id = format!("{}{index}", "a".repeat(200));
        content.push_str(&format!(
            "[[entries]]\nid = \"{id}\"\nendpoint_type = \"http_path\"\nendpoint = \"/0/{index}\"\nupstream = \"http://127.0.0.1:8080/\"\n"
        ));
    }
    content
}

fn r01_aggregate_group_toml(group_id: &str) -> String {
    let mut content = "name = \"Web\"\nvisibility = \"shared\"\n".to_owned();
    for index in 0..350 {
        content.push_str(&format!(
            "[[entries]]\nid = \"api{group_id}_{index}\"\nendpoint_type = \"http_path\"\nendpoint = \"/{group_id}/{index}\"\nupstream = \"http://127.0.0.1:8080/\"\n"
        ));
    }
    content
}

fn edited_web_toml() -> String {
    WEB.replace("endpoint = \"/web/\"", "endpoint = \"/edited/\"")
}

#[test]
fn r01_oversized_single_and_aggregate_groups_are_rejected_before_commit() {
    let single = r01_single_group_toml();
    assert!(
        single.len() < MAX_ADMIN_FRAME_BYTES,
        "R01 input must itself fit the request frame: {}",
        single.len()
    );
    let single_group = parse_service_group("g", &single).expect("parse R01 single group");
    let single_snapshot =
        RouteSnapshot::build(1, vec![single_group]).expect("valid R01 single snapshot");
    assert!(
        encoded_show_len(&single_snapshot, "g") > MAX_ADMIN_FRAME_BYTES,
        "R01 single show must overflow frame ({} bytes)",
        encoded_show_len(&single_snapshot, "g")
    );

    let (_temp, registry, consumer) = open_registry("services", 8);
    let error = registry
        .add_group("g", &single)
        .expect_err("oversized single group must be rejected before commit");
    assert!(matches!(
        error,
        ServiceError::ResponseTooLarge {
            response: "service_show",
            ..
        }
    ));
    assert!(!registry.services_dir().join("g.toml").exists());
    assert_eq!(registry.snapshot_version(), 0);
    assert!(registry.current_snapshot().groups().is_empty());
    assert!(consumer.try_recv().is_none());

    let content_a = r01_aggregate_group_toml("a");
    let content_b = r01_aggregate_group_toml("b");
    assert!(content_a.len() < MAX_ADMIN_FRAME_BYTES);
    assert!(content_b.len() < MAX_ADMIN_FRAME_BYTES);
    let group_a = parse_service_group("a", &content_a).expect("parse a");
    let group_b = parse_service_group("b", &content_b).expect("parse b");
    let snapshot_a = RouteSnapshot::build(1, vec![group_a.clone()]).expect("valid a");
    let snapshot_ab = RouteSnapshot::build(2, vec![group_a, group_b]).expect("valid ab");
    assert!(
        encoded_show_len(&snapshot_a, "a") <= MAX_ADMIN_FRAME_BYTES,
        "single gate show should fit: {}",
        encoded_show_len(&snapshot_a, "a")
    );
    assert!(
        encoded_list_len(&snapshot_ab) > MAX_ADMIN_FRAME_BYTES,
        "aggregate list should overflow: {}",
        encoded_list_len(&snapshot_ab)
    );

    let first = registry
        .add_group("a", &content_a)
        .expect("add first group");
    assert_eq!(first.snapshot_version, 1);
    let before = registry.current_snapshot();
    let error = registry
        .add_group("b", &content_b)
        .expect_err("aggregate list overflow must reject second group");
    assert!(matches!(
        error,
        ServiceError::ResponseTooLarge {
            response: "service_list",
            ..
        }
    ));
    let after = registry.current_snapshot();
    assert!(Arc::ptr_eq(&before, &after));
    assert_eq!(registry.snapshot_version(), 1);
    assert!(!registry.services_dir().join("b.toml").exists());
    assert_eq!(drain_versions(&consumer), vec![1]);
}

#[test]
fn update_candidate_overflow_is_rejected_without_changing_old_state() {
    let content_a = r01_aggregate_group_toml("a");
    let content_b = r01_aggregate_group_toml("b");
    let group_b = parse_service_group("b", &content_b).expect("parse b");
    let snapshot_ab = RouteSnapshot::build(
        2,
        vec![
            parse_service_group("a", &content_a).expect("parse a"),
            group_b,
        ],
    )
    .expect("valid ab");
    assert!(encoded_list_len(&snapshot_ab) > MAX_ADMIN_FRAME_BYTES);

    let (_temp, registry, consumer) = open_registry("services", 8);
    registry.add_group("a", &content_a).expect("add a");
    registry.add_group("b", OTHER).expect("add small b");
    let before = registry.current_snapshot();
    let before_file = fs::read_to_string(registry.services_dir().join("b.toml")).expect("read b");
    let before_versions = drain_versions(&consumer);
    assert_eq!(before_versions, vec![1, 2]);

    let error = registry
        .update_group("b", &content_b)
        .expect_err("candidate list overflow must reject update");
    assert!(matches!(
        error,
        ServiceError::ResponseTooLarge {
            response: "service_list",
            ..
        }
    ));
    let after = registry.current_snapshot();
    assert!(Arc::ptr_eq(&before, &after));
    assert_eq!(registry.snapshot_version(), 2);
    assert_eq!(
        fs::read_to_string(registry.services_dir().join("b.toml")).expect("read b after"),
        before_file
    );
    assert!(consumer.try_recv().is_none());
}

#[test]
fn boundary_exact_limit_group_is_queryable_and_one_more_byte_rejected() {
    let exact = find_boundary_toml("bound", MAX_ADMIN_FRAME_BYTES, encoded_list_len);
    let over = find_boundary_toml("bound", MAX_ADMIN_FRAME_BYTES + 1, encoded_list_len);

    let (_temp, registry, consumer) = open_registry("services", 8);
    let outcome = registry
        .add_group("bound", &exact)
        .expect("exact frame-limit group accepted");
    assert_eq!(outcome.snapshot_version, 1);
    assert_eq!(outcome.notification, NotificationOutcome::Enqueued);
    let snapshot = registry.current_snapshot();
    assert_eq!(encoded_list_len(&snapshot), MAX_ADMIN_FRAME_BYTES);
    assert_eq!(
        encoded_show_len(&snapshot, "bound"),
        MAX_ADMIN_FRAME_BYTES - 2
    );

    let registry = Arc::new(registry);
    #[cfg(unix)]
    {
        let runtime = tempfile::tempdir().expect("runtime temp dir");
        let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
        let server = AdminServer::bind_with_services(
            &endpoint,
            nexcab_protocol::admin::DaemonStatus {
                software_version: "0.1.0".to_owned(),
                node_id: "a".repeat(64),
                schema_version: 2,
            },
            Arc::clone(&registry),
        )
        .expect("bind admin server");
        thread::scope(|scope| {
            let handle =
                scope.spawn(|| server.serve_one().expect("serve boundary query connection"));
            let mut stream = IpcStream::connect(&endpoint).expect("connect raw admin stream");
            let list_request = AdminRequest {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminRequestBody::ServiceList,
            };
            let payload = encode_request(&list_request).expect("encode list");
            let mut frame = Vec::new();
            write_frame(&mut frame, &payload).expect("frame list");
            std::io::Write::write_all(&mut stream, &frame).expect("write list");
            let payload = read_frame(&mut stream)
                .expect("read list response")
                .expect("list response present");
            let response = decode_response(&payload).expect("decode list response");
            match response.body {
                AdminResponseBody::ServiceList {
                    snapshot_version,
                    groups,
                } => {
                    assert_eq!(snapshot_version, 1);
                    assert_eq!(groups.len(), 1);
                    assert_eq!(groups[0].group_id, "bound");
                }
                other => panic!("unexpected list response: {other:?}"),
            }

            let show_request = AdminRequest {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminRequestBody::ServiceShow {
                    group_id: "bound".to_owned(),
                },
            };
            let payload = encode_request(&show_request).expect("encode show");
            let mut frame = Vec::new();
            write_frame(&mut frame, &payload).expect("frame show");
            std::io::Write::write_all(&mut stream, &frame).expect("write show");
            let payload = read_frame(&mut stream)
                .expect("read show response")
                .expect("show response present");
            let response = decode_response(&payload).expect("decode show response");
            assert!(matches!(
                response.body,
                AdminResponseBody::ServiceShow {
                    snapshot_version: 1,
                    ..
                }
            ));
            drop(stream);
            assert_eq!(handle.join().expect("server thread"), 2);
        });
    }

    let before = registry.current_snapshot();
    let before_file =
        fs::read_to_string(registry.services_dir().join("bound.toml")).expect("read bound");
    let error = registry
        .update_group("bound", &over)
        .expect_err("one byte over limit must be rejected");
    assert!(matches!(
        error,
        ServiceError::ResponseTooLarge {
            response: "service_list",
            bytes,
            limit,
            ..
        } if bytes == MAX_ADMIN_FRAME_BYTES + 1 && limit == MAX_ADMIN_FRAME_BYTES
    ));
    assert!(Arc::ptr_eq(&before, &registry.current_snapshot()));
    assert_eq!(registry.snapshot_version(), 1);
    assert_eq!(
        fs::read_to_string(registry.services_dir().join("bound.toml")).expect("read bound after"),
        before_file
    );
    assert_eq!(drain_versions(&consumer), vec![1]);
}

#[test]
fn boundary_one_over_group_is_rejected_without_side_effects() {
    let over = find_boundary_toml("too-big", MAX_ADMIN_FRAME_BYTES + 1, encoded_list_len);
    let (_temp, registry, consumer) = open_registry("services", 8);
    let error = registry
        .add_group("too-big", &over)
        .expect_err("one byte over limit must be rejected");
    assert!(matches!(error, ServiceError::ResponseTooLarge { .. }));
    assert!(!registry.services_dir().join("too-big.toml").exists());
    assert_eq!(registry.snapshot_version(), 0);
    assert!(registry.current_snapshot().groups().is_empty());
    assert!(consumer.try_recv().is_none());
    assert_no_temp_files(registry.services_dir());
}

#[test]
fn startup_and_reload_reject_oversized_candidates_without_partial_state() {
    let temp = tempfile::tempdir().expect("temp directory");
    let services_dir = temp.path().join("services");
    fs::create_dir(&services_dir).expect("create services directory");
    let too_big = find_boundary_toml("startup", MAX_ADMIN_FRAME_BYTES + 1, encoded_list_len);
    let path = services_dir.join("startup.toml");
    fs::write(&path, &too_big).expect("write oversized startup file");
    let error = ServiceRegistry::open(&services_dir, 8).expect_err("startup must reject oversized");
    assert!(matches!(error, ServiceError::ResponseTooLarge { .. }));
    assert_eq!(
        fs::read_to_string(&path).expect("oversized file remains"),
        too_big
    );

    fs::remove_file(&path).expect("remove oversized startup file");
    let (registry, consumer) =
        ServiceRegistry::open(&services_dir, 8).expect("open empty registry");
    registry.add_group("web", WEB).expect("add web");
    let before = registry.current_snapshot();
    let web_before = fs::read_to_string(services_dir.join("web.toml")).expect("read web");

    let external_big = services_dir.join("big.toml");
    fs::write(&external_big, &too_big).expect("write oversized external file");
    let error = registry
        .reload()
        .expect_err("reload must reject oversized candidate");
    assert!(matches!(error, ServiceError::ResponseTooLarge { .. }));
    assert!(Arc::ptr_eq(&before, &registry.current_snapshot()));
    assert_eq!(registry.snapshot_version(), 1);
    assert_eq!(
        fs::read_to_string(services_dir.join("web.toml")).expect("web remains"),
        web_before
    );
    assert_eq!(
        fs::read_to_string(&external_big).expect("external oversized remains"),
        too_big
    );
    assert_eq!(drain_versions(&consumer), vec![1]);

    fs::remove_file(&external_big).expect("remove oversized external file");
    let group_a = find_boundary_toml("a", MAX_ADMIN_FRAME_BYTES - 2000, |snapshot| {
        encoded_show_len(snapshot, "a")
    });
    let group_b = find_boundary_toml("b", MAX_ADMIN_FRAME_BYTES - 2000, |snapshot| {
        encoded_show_len(snapshot, "b")
    });
    fs::write(services_dir.join("a.toml"), &group_a).expect("write a");
    fs::write(services_dir.join("b.toml"), &group_b).expect("write b");
    let error = registry
        .reload()
        .expect_err("reload must reject aggregate list overflow");
    assert!(matches!(
        error,
        ServiceError::ResponseTooLarge {
            response: "service_list",
            ..
        }
    ));
    assert!(Arc::ptr_eq(&before, &registry.current_snapshot()));
    assert_eq!(registry.snapshot_version(), 1);
    assert!(services_dir.join("a.toml").exists());
    assert!(services_dir.join("b.toml").exists());
    assert_eq!(
        fs::read_to_string(services_dir.join("a.toml")).expect("a remains"),
        group_a
    );

    fs::remove_file(services_dir.join("a.toml")).expect("remove a");
    fs::remove_file(services_dir.join("b.toml")).expect("remove b");
    let reloaded = registry
        .reload()
        .expect("reload after removing oversized files");
    assert_eq!(reloaded.snapshot_version, 2);
    assert!(registry.current_snapshot().group("web").is_some());
}

#[test]
fn external_edits_are_not_applied_by_enable_disable_update_or_remove() {
    let (_temp, registry, consumer) = open_registry("services", 8);
    registry.add_group("web", WEB).expect("add web");
    let _ = drain_versions(&consumer);
    let path = registry.services_dir().join("web.toml");
    let edited = edited_web_toml();
    fs::write(&path, &edited).expect("external edit");
    let baseline = registry.current_snapshot();
    let baseline_file = fs::read_to_string(&path).expect("read edited file");

    for result in [
        registry.set_enabled("web", false),
        registry.set_enabled("web", true),
        registry.add_group("web", WEB_UPDATED),
        registry.update_group("web", WEB_UPDATED),
        registry.remove_group("web"),
    ] {
        let error = result.expect_err("unloaded external edit must reject mutation");
        assert!(
            matches!(error, ServiceError::ReloadRequired { .. }),
            "unexpected error: {error:?}"
        );
        assert!(Arc::ptr_eq(&baseline, &registry.current_snapshot()));
        assert_eq!(registry.snapshot_version(), 1);
        assert_eq!(
            fs::read_to_string(&path).expect("disk edit preserved"),
            baseline_file
        );
        assert_eq!(
            baseline.group("web").expect("old snapshot").entries[0]
                .endpoint
                .as_deref(),
            Some("/web/")
        );
        assert!(consumer.try_recv().is_none());
    }

    let reloaded = registry.reload().expect("explicit reload accepts edit");
    assert_eq!(reloaded.snapshot_version, 2);
    let edited_snapshot = registry.current_snapshot();
    assert_eq!(
        edited_snapshot.group("web").expect("web").entries[0]
            .endpoint
            .as_deref(),
        Some("/edited/")
    );
    let disabled = registry
        .set_enabled("web", false)
        .expect("disable after reload");
    assert_eq!(disabled.snapshot_version, 3);
    let updated = registry
        .update_group("web", WEB_UPDATED)
        .expect("update after reload");
    assert_eq!(updated.snapshot_version, 4);
    let removed = registry.remove_group("web").expect("remove after reload");
    assert_eq!(removed.snapshot_version, 5);
    assert!(!path.exists());

    // External deletion of a loaded file is also an unloaded change.
    registry.add_group("other", OTHER).expect("add other");
    let other_path = registry.services_dir().join("other.toml");
    fs::remove_file(&other_path).expect("external delete");
    let before_delete_snapshot = registry.current_snapshot();
    assert!(matches!(
        registry.add_group("other", OTHER),
        Err(ServiceError::ReloadRequired { .. })
    ));
    assert!(!other_path.exists());
    let error = registry
        .set_enabled("other", false)
        .expect_err("external deletion must reject");
    assert!(matches!(error, ServiceError::ReloadRequired { .. }));
    assert!(Arc::ptr_eq(
        &before_delete_snapshot,
        &registry.current_snapshot()
    ));
    assert!(registry.current_snapshot().group("other").is_some());
    let reloaded = registry.reload().expect("reload after external deletion");
    assert_eq!(reloaded.snapshot_version, 7);
    assert!(registry.current_snapshot().group("other").is_none());
    assert!(!other_path.exists());
}

#[test]
fn reload_failure_from_other_group_has_no_partial_application() {
    let (_temp, registry, consumer) = open_registry("services", 8);
    registry.add_group("web", WEB).expect("add web");
    registry.add_group("other", OTHER).expect("add other");
    let _ = drain_versions(&consumer);
    let baseline = registry.current_snapshot();
    let web_path = registry.services_dir().join("web.toml");
    let other_path = registry.services_dir().join("other.toml");
    let edited_web = edited_web_toml();
    fs::write(&web_path, &edited_web).expect("edit web");
    fs::write(&other_path, "entries = [").expect("invalid other");
    let error = registry
        .reload()
        .expect_err("invalid other must fail reload");
    assert!(matches!(error, ServiceError::Parse { .. }));
    assert!(Arc::ptr_eq(&baseline, &registry.current_snapshot()));
    assert_eq!(registry.snapshot_version(), 2);
    assert_eq!(
        baseline.group("web").expect("web").entries[0]
            .endpoint
            .as_deref(),
        Some("/web/")
    );
    assert_eq!(
        fs::read_to_string(&web_path).expect("web edit preserved"),
        edited_web
    );
    assert_eq!(
        fs::read_to_string(&other_path).expect("invalid other preserved"),
        "entries = ["
    );
    assert!(consumer.try_recv().is_none());

    fs::write(&other_path, OTHER).expect("restore valid other");
    let reloaded = registry.reload().expect("reload after fixing other");
    assert_eq!(reloaded.snapshot_version, 3);
    let snapshot = registry.current_snapshot();
    assert_eq!(
        snapshot.group("web").expect("web").entries[0]
            .endpoint
            .as_deref(),
        Some("/edited/")
    );
    assert!(snapshot.group("other").is_some());
}

#[test]
fn long_group_ids_support_full_crud_restart_and_platform_boundaries() {
    let long_id = "a".repeat(240);
    let max_id = "b".repeat(250);
    let content = |group_id: &str, endpoint: &str| {
        format!(
            "name = \"Long\"\n[[entries]]\nid = \"{group_id}-api\"\nendpoint_type = \"http_path\"\nendpoint = \"{endpoint}\"\nupstream = \"127.0.0.1:8080\"\n"
        )
    };
    let long_content = content(&long_id, "/long/");
    let updated_content = long_content.replace("/long/", "/long2/");
    let max_content = content(&max_id, "/max/");

    let temp = tempfile::tempdir().expect("temp directory");
    let services_dir = temp.path().join("services");
    fs::create_dir(&services_dir).expect("create services directory");
    {
        let (registry, consumer) = ServiceRegistry::open(&services_dir, 8).expect("open registry");
        assert_eq!(
            registry
                .add_group(&long_id, &long_content)
                .expect("add long group")
                .snapshot_version,
            1
        );
        let file = services_dir.join(format!("{long_id}.toml"));
        assert_eq!(
            file.file_name().expect("file name").len(),
            long_id.len() + ".toml".len()
        );
        assert!(file.is_file());
        assert_no_temp_files(&services_dir);
        assert!(registry.current_snapshot().group(&long_id).is_some());
        assert!(encoded_show_len(&registry.current_snapshot(), &long_id) <= MAX_ADMIN_FRAME_BYTES);

        assert_eq!(
            registry
                .update_group(&long_id, &updated_content)
                .expect("update long group")
                .snapshot_version,
            2
        );
        assert_eq!(
            registry
                .set_enabled(&long_id, false)
                .expect("disable long group")
                .snapshot_version,
            3
        );
        assert_eq!(
            registry
                .set_enabled(&long_id, true)
                .expect("enable long group")
                .snapshot_version,
            4
        );
        assert_no_temp_files(&services_dir);
        assert_eq!(
            registry
                .add_group(&max_id, &max_content)
                .expect("add 250-byte group id")
                .snapshot_version,
            5
        );
        assert_no_temp_files(&services_dir);
        assert!(services_dir.join(format!("{max_id}.toml")).is_file());
        let _ = consumer;
    }

    let (restored, consumer) = ServiceRegistry::open(&services_dir, 8).expect("reopen registry");
    assert_eq!(restored.snapshot_version(), 0);
    let long_group = restored.current_snapshot();
    assert_eq!(
        long_group
            .group(&long_id)
            .expect("long group restored")
            .entries[0]
            .endpoint
            .as_deref(),
        Some("/long2/")
    );
    assert!(long_group.group(&max_id).is_some());
    assert_eq!(
        restored
            .update_group(&long_id, &long_content)
            .expect("update long group after restart")
            .snapshot_version,
        1
    );
    assert_eq!(
        restored
            .set_enabled(&long_id, false)
            .expect("disable after restart")
            .snapshot_version,
        2
    );
    assert_eq!(
        restored
            .remove_group(&long_id)
            .expect("remove long group")
            .snapshot_version,
        3
    );
    assert!(!services_dir.join(format!("{long_id}.toml")).exists());
    assert_no_temp_files(&services_dir);

    assert_eq!(drain_versions(&consumer), vec![1, 2, 3]);
    let before = restored.current_snapshot();
    let too_long = "c".repeat(251);
    let error = restored
        .add_group(&too_long, &content(&too_long, "/too-long/"))
        .expect_err("251-byte group id must be rejected");
    assert!(matches!(error, ServiceError::InvalidGroupId { .. }));
    for reserved in ["CON", "con", "nul.v1", "COM1", "LPT9.backup", "trailing."] {
        let content = content(reserved, "/reserved/");
        let error = restored
            .add_group(reserved, &content)
            .expect_err("reserved/invalid group id must be rejected");
        assert!(
            matches!(error, ServiceError::InvalidGroupId { .. }),
            "unexpected error for {reserved}: {error:?}"
        );
        assert!(!services_dir.join(format!("{reserved}.toml")).exists());
    }
    assert!(Arc::ptr_eq(&before, &restored.current_snapshot()));
    assert_eq!(restored.snapshot_version(), 3);
    assert!(consumer.try_recv().is_none());
}

/// Raw file names and byte contents of one services directory.
///
/// Comparing this snapshot avoids relying on `Path::exists`, which aliases
/// names differing only by case on case-insensitive filesystems.
fn directory_file_entries(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut entries: Vec<(String, Vec<u8>)> = fs::read_dir(dir)
        .expect("read services directory")
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            entry
                .file_type()
                .map(|kind| kind.is_file())
                .unwrap_or(false)
        })
        .map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let contents = fs::read(entry.path()).expect("read service file");
            (name, contents)
        })
        .collect();
    entries.sort();
    entries
}

#[test]
fn case_insensitive_group_ids_collide_and_external_collisions_match_filesystem() {
    let (_temp, registry, consumer) = open_registry("services", 8);
    registry.add_group("web", WEB).expect("add web");
    let before = registry.current_snapshot();
    let entries_before = directory_file_entries(registry.services_dir());
    assert_eq!(
        entries_before,
        vec![("web.toml".to_owned(), WEB.as_bytes().to_vec())]
    );
    let error = registry
        .add_group("Web", &OTHER.replace("/other/", "/other2/"))
        .expect_err("case-colliding group id");
    assert!(matches!(error, ServiceError::Conflict { .. }));
    assert!(Arc::ptr_eq(&before, &registry.current_snapshot()));
    assert_eq!(registry.snapshot_version(), 1);
    // Compare the raw directory entry names and contents instead of a single
    // case-folded path lookup.
    assert_eq!(
        directory_file_entries(registry.services_dir()),
        entries_before
    );
    assert_eq!(drain_versions(&consumer), vec![1]);

    let temp = tempfile::tempdir().expect("temp directory");
    let services_dir = temp.path().join("services");
    fs::create_dir(&services_dir).expect("create services directory");
    let alpha = "[[entries]]\nid = \"alpha-api\"\nendpoint_type = \"http_path\"\nendpoint = \"/alpha/\"\nupstream = \"127.0.0.1:8080\"\n";
    let upper = "[[entries]]\nid = \"upper-api\"\nendpoint_type = \"http_path\"\nendpoint = \"/upper/\"\nupstream = \"127.0.0.1:8080\"\n";

    // Detect the volume's case behavior before choosing the expected outcome.
    let probe_upper = services_dir.join("CaseProbe.tmp");
    let probe_lower = services_dir.join("caseprobe.tmp");
    fs::write(&probe_upper, b"probe").expect("write case probe");
    let case_sensitive = !probe_lower.exists();
    fs::remove_file(&probe_upper).expect("remove case probe");

    fs::write(services_dir.join("Alpha.toml"), alpha).expect("write Alpha");
    fs::write(services_dir.join("alpha.toml"), upper).expect("write alpha");
    if case_sensitive {
        let error = ServiceRegistry::open(&services_dir, 8).expect_err("case collision startup");
        assert!(matches!(error, ServiceError::Conflict { .. }));
        assert_eq!(
            directory_file_entries(&services_dir),
            vec![
                ("Alpha.toml".to_owned(), alpha.as_bytes().to_vec()),
                ("alpha.toml".to_owned(), upper.as_bytes().to_vec()),
            ]
        );
    } else {
        // On a case-insensitive volume both spellings address one file: the
        // second write replaces the first, so a single group loads and adding
        // another case variant still collides.
        assert_eq!(
            directory_file_entries(&services_dir),
            vec![("Alpha.toml".to_owned(), upper.as_bytes().to_vec())]
        );
        let (registry, _consumer) = ServiceRegistry::open(&services_dir, 8)
            .expect("one case-folded group file loads on a case-insensitive volume");
        assert_eq!(registry.snapshot_version(), 0);
        assert_eq!(registry.current_snapshot().groups().len(), 1);
        let error = registry
            .add_group("alpha", WEB)
            .expect_err("case-colliding group id after startup");
        assert!(matches!(error, ServiceError::Conflict { .. }));
        assert_eq!(registry.snapshot_version(), 0);
    }
}

#[test]
fn consumer_contract_recovers_latest_after_more_than_32_commits() {
    let (_temp, registry, consumer) = open_registry("services", 32);
    let initial = consumer.sync_latest(&registry);
    assert_eq!(initial.version(), 0);
    assert!(initial.groups().is_empty());

    let mut outcomes = Vec::new();
    for index in 0..40u32 {
        let group_id = format!("g{index}");
        let content = format!(
            "name = \"G{index}\"\n[[entries]]\nid = \"{group_id}-api\"\nendpoint_type = \"http_path\"\nendpoint = \"/g{index}/\"\nupstream = \"127.0.0.1:8080\"\n"
        );
        let outcome = registry.add_group(&group_id, &content).expect("add group");
        assert_eq!(outcome.snapshot_version, u64::from(index) + 1);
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
    assert_eq!(registry.snapshot_version(), 40);

    let mut applied_version = 0u64;
    let mut seen = 0usize;
    while let Some(notification) = consumer.try_recv() {
        seen += 1;
        assert!(notification.version() > applied_version);
        applied_version = notification.version();
    }
    assert_eq!(seen, 32);
    assert_eq!(applied_version, 32);
    assert!(consumer.try_recv().is_none());

    // Overflow recovery: re-read the latest published snapshot.
    let recovered = consumer.sync_latest(&registry);
    assert_eq!(recovered.version(), 40);
    assert!(recovered.group("g39").is_some());
    applied_version = recovered.version();
    assert_eq!(applied_version, 40);

    let content = "name = \"G40\"\n[[entries]]\nid = \"g40-api\"\nendpoint_type = \"http_path\"\nendpoint = \"/g40/\"\nupstream = \"127.0.0.1:8080\"\n";
    let next = registry.add_group("g40", content).expect("add g40");
    assert_eq!(next.snapshot_version, 41);
    assert_eq!(next.notification, NotificationOutcome::Enqueued);
    let notification = consumer.try_recv().expect("post-recovery notification");
    assert_eq!(notification.version(), 41);
    assert!(notification.snapshot.group("g40").is_some());
    assert_eq!(consumer.sync_latest(&registry).version(), 41);
}
