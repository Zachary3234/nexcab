//! Integration tests for CAB-007 local service registry behavior.

use std::fs;
use std::sync::{Arc, Barrier};
use std::thread;

use nexcab_daemon::runtime::DaemonRuntime;
use nexcab_daemon::services::{
    NotificationOutcome, RouteChangeKind, ServiceError, ServiceRegistry,
};
use nexcab_protocol::node_message::DirectoryUpdate;
use rusqlite::Connection;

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
) -> (
    tempfile::TempDir,
    ServiceRegistry,
    std::sync::mpsc::Receiver<nexcab_daemon::services::RouteChangeNotification>,
) {
    let temp = tempfile::tempdir().expect("temp directory");
    let services_dir = temp.path().join(label);
    fs::create_dir(&services_dir).expect("create services directory");
    let (registry, receiver) =
        ServiceRegistry::open(&services_dir, capacity).expect("open registry");
    (temp, registry, receiver)
}

#[test]
fn toml_import_crud_and_immediate_snapshot_queries() {
    let (_temp, registry, receiver) = open_registry("services", 16);
    let initial = registry.current_snapshot();
    assert_eq!(initial.version(), 0);
    assert!(initial.groups().is_empty());

    let added = registry.add_group("web", WEB).expect("add web");
    assert_eq!(added.snapshot_version, 1);
    assert_eq!(added.notification, NotificationOutcome::Delivered);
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

    let versions: Vec<u64> = receiver.try_iter().map(|item| item.version()).collect();
    assert_eq!(versions, vec![1, 2, 3, 4, 5]);
    let kinds: Vec<RouteChangeKind> = receiver.try_iter().map(|item| item.kind).collect();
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
    assert!(receiver.try_recv().is_err());
}

#[test]
fn duplicate_conflict_and_invalid_config_leave_state_and_files_unchanged() {
    let (_temp, registry, _receiver) = open_registry("services", 8);
    registry.add_group("web", WEB).expect("add web");
    registry.add_group("other", OTHER).expect("add other");
    let baseline = registry.current_snapshot();
    let web_file_before =
        fs::read_to_string(registry.services_dir().join("web.toml")).expect("read web file");

    let error = registry.add_group("web", WEB).expect_err("duplicate group");
    assert!(matches!(error, ServiceError::GroupExists { .. }));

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
    assert_eq!(reloaded.notification, NotificationOutcome::Delivered);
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
    let notification_versions: Vec<u64> = receiver.try_iter().map(|item| item.version()).collect();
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
    let remaining: Vec<u64> = receiver.try_iter().map(|item| item.version()).collect();
    assert_eq!(remaining, vec![3]);
}

#[test]
fn queue_full_and_closed_receiver_are_observable_without_rollback() {
    let (_temp, registry, receiver) = open_registry("services", 1);
    let first = registry.add_group("web", WEB).expect("first add");
    assert_eq!(first.notification, NotificationOutcome::Delivered);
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
    assert_eq!(third.notification, NotificationOutcome::Delivered);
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
    assert!(!registry.services_dir().join(".web.toml.tmp").exists());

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
    // the already-opened store (matching the CAB-005 write-failure fixture).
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
    assert_eq!(added.notification, NotificationOutcome::Delivered);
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
