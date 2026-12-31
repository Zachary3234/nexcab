#![cfg(unix)]

//! CLI integration tests for service registration commands.

use std::fs;
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::sync::Arc;
use std::thread;

use nexcab_daemon::admin::AdminServer;
use nexcab_daemon::services::ServiceRegistry;
use nexcab_platform::AdminEndpoint;
use nexcab_protocol::admin::DaemonStatus;

const WEB: &str = r#"
name = "Web"
visibility = "shared"
[[entries]]
id = "api"
name = "Web API"
endpoint_type = "http_path"
endpoint = "/web/"
upstream = "http://127.0.0.1:8080/v1/"
"#;

const WEB_UPDATED: &str = r#"
name = "Web 2"
visibility = "shared"
[[entries]]
id = "api"
name = "Web API 2"
endpoint_type = "http_path"
endpoint = "/web2/"
upstream = "http://127.0.0.1:8081/"
"#;

const CONFLICT: &str = r#"
[[entries]]
id = "conflict"
endpoint_type = "http_path"
endpoint = "/web2/models"
upstream = "127.0.0.1:9090"
"#;

fn sample_status() -> DaemonStatus {
    DaemonStatus {
        software_version: "0.1.0".to_owned(),
        node_id: "0123456789abcdef".repeat(4),
        schema_version: 2,
    }
}

struct CliRun {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

fn run_cli(runtime_dir: &Path, args: &[&str]) -> CliRun {
    let output = Command::new(env!("CARGO_BIN_EXE_nexcab"))
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .args(args)
        .output()
        .expect("run nexcab");
    CliRun {
        status: output.status,
        stdout: String::from_utf8(output.stdout).expect("utf8 stdout"),
        stderr: String::from_utf8(output.stderr).expect("utf8 stderr"),
    }
}

fn run_cli_with_server(server: &AdminServer, runtime: &Path, args: &[&str]) -> CliRun {
    let expected_requests = 1;
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve cli connection"));
        let run = run_cli(runtime, args);
        let served = handle.join().expect("server thread panicked");
        assert_eq!(
            served, expected_requests,
            "CLI command should send {expected_requests} request(s): {args:?}"
        );
        run
    })
}

#[test]
fn service_commands_work_end_to_end_against_admin_server() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home = tempfile::tempdir().expect("home temp dir");
    let services_dir = home.path().join("services");
    fs::create_dir(&services_dir).expect("create services directory");
    let (registry, _receiver) =
        ServiceRegistry::open(&services_dir, 16).expect("open service registry");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind_with_services(&endpoint, sample_status(), Arc::new(registry))
        .expect("bind admin server")
        .with_gateway("[::1]:9876".parse().unwrap());

    let work = tempfile::tempdir().expect("work temp dir");
    let web_path = work.path().join("web.toml");
    let conflict_path = work.path().join("conflict.toml");
    let invalid_path = work.path().join("invalid.toml");
    fs::write(&web_path, WEB).expect("write web file");
    fs::write(&conflict_path, CONFLICT).expect("write conflict file");
    fs::write(&invalid_path, "entries = [").expect("write invalid file");

    let added = run_cli_with_server(
        &server,
        runtime.path(),
        &["service", "add", web_path.to_str().unwrap()],
    );
    assert_eq!(added.status.code(), Some(0), "stderr: {}", added.stderr);
    assert_eq!(
        added.stdout,
        "snapshot_version: 1\nnotification: enqueued\n"
    );
    assert_eq!(added.stderr, "");

    let listed = run_cli_with_server(&server, runtime.path(), &["service", "list"]);
    assert_eq!(listed.status.code(), Some(0), "stderr: {}", listed.stderr);
    assert_eq!(
        listed.stdout,
        "snapshot_version: 1\n\nlocal:\n  group: web (Web) enabled=true\n    entry: http://[::1]:9876/api/web/ id=api (Web API) endpoint_type=http_path\n"
    );
    assert_eq!(listed.stderr, "");
    let shortcut = run_cli_with_server(&server, runtime.path(), &["services"]);
    assert_eq!(shortcut.status.code(), Some(0));
    assert_eq!(shortcut.stdout, listed.stdout);
    assert_eq!(shortcut.stderr, listed.stderr);
    for args in [
        &["service", "list", "--local"][..],
        &["services", "--local"][..],
    ] {
        let local = run_cli_with_server(&server, runtime.path(), args);
        assert_eq!(local.status.code(), Some(0), "{args:?}: {}", local.stderr);
        assert_eq!(local.stdout, listed.stdout);
        assert!(local.stderr.is_empty());
    }

    for args in [&["service", "list", "web"][..], &["services", "web"][..]] {
        let detail = run_cli_with_server(&server, runtime.path(), args);
        assert_eq!(
            detail.status.code(),
            Some(0),
            "args {args:?}: {}",
            detail.stderr
        );
        assert_eq!(
            detail.stdout,
            "snapshot_version: 1\ngroup: web (Web) visibility=shared enabled=true\n  entry: api (Web API) endpoint_type=http_path endpoint=/web/ upstream=http://127.0.0.1:8080/v1/ visibility=shared auth=false\n"
        );
        assert!(detail.stderr.is_empty());
    }

    fs::write(&web_path, WEB_UPDATED).expect("write updated web file");
    let updated = run_cli_with_server(
        &server,
        runtime.path(),
        &["service", "add", web_path.to_str().unwrap()],
    );
    assert_eq!(updated.status.code(), Some(0), "stderr: {}", updated.stderr);
    assert_eq!(
        updated.stdout,
        "snapshot_version: 2\nnotification: enqueued\n"
    );

    let conflict = run_cli_with_server(
        &server,
        runtime.path(),
        &["service", "add", conflict_path.to_str().unwrap()],
    );
    assert_eq!(conflict.status.code(), Some(5));
    assert_eq!(conflict.stdout, "");
    assert!(
        conflict.stderr.contains("service_conflict"),
        "unexpected stderr: {}",
        conflict.stderr
    );

    let invalid = run_cli_with_server(
        &server,
        runtime.path(),
        &["service", "add", invalid_path.to_str().unwrap()],
    );
    assert_eq!(invalid.status.code(), Some(5));
    assert!(
        invalid.stderr.contains("invalid_service"),
        "unexpected stderr: {}",
        invalid.stderr
    );

    let listed = run_cli_with_server(&server, runtime.path(), &["service", "list"]);
    assert_eq!(listed.status.code(), Some(0));
    assert!(listed.stdout.starts_with("snapshot_version: 2\n"));
    assert!(listed.stdout.contains("group: web (Web 2)"));
    assert!(listed.stdout.contains("http://[::1]:9876/api/web2/"));

    let disabled = run_cli_with_server(&server, runtime.path(), &["service", "disable", "web"]);
    assert_eq!(disabled.status.code(), Some(0));
    assert_eq!(
        disabled.stdout,
        "snapshot_version: 3\nnotification: enqueued\n"
    );
    let listed = run_cli_with_server(&server, runtime.path(), &["service", "list"]);
    assert!(listed.stdout.contains("group: web (Web 2) enabled=false"));

    assert!(listed.stdout.contains("/api/web2/ (unavailable)"));
    let enabled = run_cli_with_server(&server, runtime.path(), &["service", "enable", "web"]);
    assert_eq!(enabled.status.code(), Some(0));
    assert_eq!(
        enabled.stdout,
        "snapshot_version: 4\nnotification: enqueued\n"
    );
    let listed = run_cli_with_server(&server, runtime.path(), &["service", "list"]);
    assert!(listed.stdout.contains("group: web (Web 2) enabled=true"));

    let removed = run_cli_with_server(&server, runtime.path(), &["service", "remove", "web"]);
    assert_eq!(removed.status.code(), Some(0));
    assert_eq!(
        removed.stdout,
        "snapshot_version: 5\nnotification: enqueued\n"
    );
    let listed = run_cli_with_server(&server, runtime.path(), &["service", "list"]);
    assert_eq!(listed.stdout, "snapshot_version: 5\n\nlocal:\n");

    fs::write(services_dir.join("extra.toml"), WEB).expect("write external service file");
    let reloaded = run_cli_with_server(&server, runtime.path(), &["service", "reload"]);
    assert_eq!(
        reloaded.status.code(),
        Some(0),
        "stderr: {}",
        reloaded.stderr
    );
    assert_eq!(
        reloaded.stdout,
        "snapshot_version: 6\nnotification: enqueued\n"
    );
    let listed = run_cli_with_server(&server, runtime.path(), &["service", "list"]);
    assert!(listed.stdout.starts_with("snapshot_version: 6\n"));
    assert!(listed.stdout.contains("group: extra (Web)"));
}

#[test]
fn service_usage_errors_exit_two_without_connecting() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let cases = [
        (&["service"][..], "missing service subcommand"),
        (&["service", "add"][..], "requires a TOML file path"),
        (
            &["service", "update", "web.toml"][..],
            "unknown service subcommand",
        ),
        (
            &["service", "port", "nas:web", "auto"][..],
            "unknown service subcommand",
        ),
        (
            &["services", "web", "extra"][..],
            "unexpected extra arguments",
        ),
        (
            &["service", "add", "web.toml", "--update"][..],
            "requires a TOML file path",
        ),
        (
            &["service", "add", "--update", "web.toml"][..],
            "requires a TOML file path",
        ),
        (&["service", "remove"][..], "requires a service group id"),
        (&["service", "enable"][..], "requires a service group id"),
        (&["service", "disable"][..], "requires a service group id"),
        (
            &["service", "list", ""][..],
            "service group id must not be empty",
        ),
        (&["services", ""][..], "service group id must not be empty"),
        (
            &["service", "list", "--group", "abc"][..],
            "requires NODE:GROUP",
        ),
        (
            &["service", "show", "web"][..],
            "unknown service subcommand",
        ),
        (
            &["service", "list", "web", "extra"][..],
            "unexpected extra arguments",
        ),
        (
            &["service", "reload", "extra"][..],
            "unexpected extra arguments",
        ),
        (&["reload"][..], "unknown command or option"),
        (
            &["service", "list", "--node"][..],
            "requires a node reference",
        ),
        (&["service", "add", "not_toml.txt"][..], ".toml extension"),
        (
            &["service", "add", "--update"][..],
            "unknown service add option",
        ),
    ];
    for (args, expected) in cases {
        let run = run_cli(runtime.path(), args);
        assert_eq!(run.status.code(), Some(2), "args: {args:?}");
        assert_eq!(run.stdout, "", "args: {args:?}");
        assert!(
            run.stderr.contains(expected),
            "args: {args:?}, stderr: {}",
            run.stderr
        );
    }
}

#[test]
fn cli_reports_response_too_large_and_reload_required() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home = tempfile::tempdir().expect("home temp dir");
    let services_dir = home.path().join("services");
    fs::create_dir(&services_dir).expect("create services directory");
    let (registry, _consumer) =
        ServiceRegistry::open(&services_dir, 8).expect("open service registry");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind_with_services(&endpoint, sample_status(), Arc::new(registry))
        .expect("bind admin server")
        .with_gateway("[::1]:9876".parse().unwrap());

    let work = tempfile::tempdir().expect("work temp dir");
    let oversized_path = work.path().join("g.toml");
    let web_path = work.path().join("web.toml");
    fs::write(&web_path, WEB).expect("write web");
    let mut oversized = "name = \"Web\"\nvisibility = \"shared\"\n".to_owned();
    for index in 0..180 {
        let id = format!("{}{index}", "a".repeat(200));
        oversized.push_str(&format!(
            "[[entries]]\nid = \"{id}\"\nendpoint_type = \"http_path\"\nendpoint = \"/0/{index}\"\nupstream = \"http://127.0.0.1:8080/\"\n"
        ));
    }
    assert!(oversized.len() < 64 * 1024);
    fs::write(&oversized_path, oversized).expect("write oversized group");

    let oversized = run_cli_with_server(
        &server,
        runtime.path(),
        &["service", "add", oversized_path.to_str().unwrap()],
    );
    assert_eq!(oversized.status.code(), Some(5));
    assert!(
        oversized.stderr.contains("response_too_large"),
        "unexpected stderr: {}",
        oversized.stderr
    );
    assert!(!services_dir.join("g.toml").exists());

    let added = run_cli_with_server(
        &server,
        runtime.path(),
        &["service", "add", web_path.to_str().unwrap()],
    );
    assert_eq!(
        added.stdout,
        "snapshot_version: 1\nnotification: enqueued\n"
    );

    let web_file = services_dir.join("web.toml");
    let edited = WEB.replace("endpoint = \"/web/\"", "endpoint = \"/edited/\"");
    fs::write(&web_file, &edited).expect("external edit");
    let replaced = run_cli_with_server(
        &server,
        runtime.path(),
        &["service", "add", web_path.to_str().unwrap()],
    );
    assert_eq!(replaced.status.code(), Some(5));
    assert!(
        replaced.stderr.contains("reload_required"),
        "{}",
        replaced.stderr
    );
    assert_eq!(fs::read_to_string(&web_file).unwrap(), edited);
    let disable = run_cli_with_server(&server, runtime.path(), &["service", "disable", "web"]);
    assert_eq!(disable.status.code(), Some(5));
    assert!(
        disable.stderr.contains("reload_required"),
        "unexpected stderr: {}",
        disable.stderr
    );
    assert_eq!(
        fs::read_to_string(&web_file).expect("disk edit preserved"),
        edited
    );
    let shown = run_cli_with_server(&server, runtime.path(), &["service", "list", "web"]);
    assert!(shown.stdout.starts_with("snapshot_version: 1\n"));
    assert!(shown.stdout.contains("endpoint=/web/"));

    let reloaded = run_cli_with_server(&server, runtime.path(), &["service", "reload"]);
    assert_eq!(reloaded.status.code(), Some(0));
    assert_eq!(
        reloaded.stdout,
        "snapshot_version: 2\nnotification: enqueued\n"
    );
    let disabled = run_cli_with_server(&server, runtime.path(), &["service", "disable", "web"]);
    assert_eq!(disabled.status.code(), Some(0));
    assert_eq!(
        disabled.stdout,
        "snapshot_version: 3\nnotification: enqueued\n"
    );
}

#[test]
fn cli_surfaces_oversized_error_fallback_and_recovers_without_side_effects() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home = tempfile::tempdir().expect("home temp dir");
    let services_dir = home.path().join("services");
    fs::create_dir(&services_dir).expect("create services directory");
    fs::write(services_dir.join("g1.toml"), WEB).expect("write existing service");
    let (registry, consumer) =
        ServiceRegistry::open(&services_dir, 8).expect("open service registry");
    let registry = Arc::new(registry);
    let before_snapshot = registry.current_snapshot();
    let before_file = fs::read_to_string(services_dir.join("g1.toml")).expect("read g1");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind_with_services(&endpoint, sample_status(), Arc::clone(&registry))
        .expect("bind admin server")
        .with_gateway("[::1]:9876".parse().unwrap());

    let work = tempfile::tempdir().expect("work temp dir");
    let bad_path = work.path().join("bad.toml");
    let mut bad_toml = String::from("name = \"");
    bad_toml.push_str(&"a".repeat(40000));
    fs::write(&bad_path, bad_toml).expect("write bad toml");

    let add = run_cli_with_server(
        &server,
        runtime.path(),
        &["service", "add", bad_path.to_str().expect("utf8 path")],
    );
    assert_eq!(add.status.code(), Some(5));
    assert_eq!(add.stdout, "");
    assert!(
        !add.stderr.contains("closed the connection"),
        "unexpected stderr: {}",
        add.stderr
    );
    assert!(
        add.stderr.contains("invalid_service"),
        "stderr: {}",
        add.stderr
    );
    assert!(
        add.stderr
            .contains(nexcab_daemon::admin::OVERSIZED_ERROR_FALLBACK_MESSAGE),
        "stderr: {}",
        add.stderr
    );

    let huge_id = "\"".repeat(35000);
    let show = run_cli_with_server(&server, runtime.path(), &["service", "list", &huge_id]);
    assert_eq!(show.status.code(), Some(5));
    assert_eq!(show.stdout, "");
    assert!(
        !show.stderr.contains("closed the connection"),
        "unexpected stderr: {}",
        show.stderr
    );
    assert!(
        show.stderr.contains("service_not_found"),
        "stderr: {}",
        show.stderr
    );
    assert!(
        show.stderr
            .contains(nexcab_daemon::admin::OVERSIZED_ERROR_FALLBACK_MESSAGE),
        "stderr: {}",
        show.stderr
    );

    let listed = run_cli_with_server(&server, runtime.path(), &["service", "list"]);
    assert_eq!(listed.status.code(), Some(0), "stderr: {}", listed.stderr);
    assert!(listed.stdout.starts_with("snapshot_version: 0\n"));
    assert!(listed.stdout.contains("group: g1 (Web)"));
    let status = run_cli_with_server(&server, runtime.path(), &["status"]);
    assert_eq!(status.status.code(), Some(0), "stderr: {}", status.stderr);
    assert!(status.stdout.starts_with("daemon: running\n"));

    let after_snapshot = registry.current_snapshot();
    assert!(Arc::ptr_eq(&before_snapshot, &after_snapshot));
    assert_eq!(after_snapshot.version(), 0);
    assert!(after_snapshot.group("g1").is_some());
    assert!(consumer.try_recv().is_none());
    assert_eq!(
        fs::read_to_string(services_dir.join("g1.toml")).expect("read g1 after"),
        before_file
    );
    assert!(!services_dir.join("bad.toml").exists());
    let names: Vec<String> = fs::read_dir(&services_dir)
        .expect("read services dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(names, vec!["g1.toml".to_owned()]);
}

#[test]
fn write_response_loss_exits_five_without_retrying_or_second_request() {
    use nexcab_protocol::admin::{AdminRequest, AdminRequestBody, decode_request};
    use nexcab_protocol::frame::read_frame;
    use std::os::unix::net::UnixListener;

    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let work = tempfile::tempdir().expect("work temp dir");
    let web_path = work.path().join("web.toml");
    fs::write(&web_path, WEB).expect("write web file");
    let endpoint = runtime.path().join("nexcab").join("admin.sock");
    fs::create_dir_all(endpoint.parent().expect("parent")).expect("endpoint parent");
    let listener = UnixListener::bind(&endpoint).expect("bind fake server");
    listener
        .set_nonblocking(true)
        .expect("nonblocking listener");
    let accepted = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let handler_accepted = Arc::clone(&accepted);
    let handler_stop = Arc::clone(&stop);
    let handler = thread::spawn(move || {
        while !handler_stop.load(std::sync::atomic::Ordering::SeqCst) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let sequence =
                        handler_accepted.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    stream
                        .set_nonblocking(false)
                        .expect("blocking accepted stream");
                    let payload = read_frame(&mut stream)
                        .expect("read request frame")
                        .expect("request present");
                    let request: AdminRequest = decode_request(&payload).expect("decode request");
                    assert_eq!(sequence, 0, "the CLI must not retry on a second connection");
                    assert!(matches!(request.body, AdminRequestBody::ServiceAdd { .. }));
                    // Drop the connection without writing any response.
                    drop(stream);
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(std::time::Duration::from_millis(5));
                }
                Err(error) => panic!("accept failed: {error}"),
            }
        }
    });
    let output = Command::new(env!("CARGO_BIN_EXE_nexcab"))
        .env("XDG_RUNTIME_DIR", runtime.path())
        .args(["service", "add", web_path.to_str().expect("path")])
        .output()
        .expect("run nexcab");
    thread::sleep(std::time::Duration::from_millis(50));
    stop.store(true, std::sync::atomic::Ordering::SeqCst);
    handler.join().expect("fake server thread");
    assert_eq!(accepted.load(std::sync::atomic::Ordering::SeqCst), 1);
    assert_eq!(output.status.code(), Some(5));
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(
        stderr.contains("admin request failed") && stderr.contains("closed the connection"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn service_add_group_imports_to_exact_path_and_defaults_to_root() {
    use nexcab_daemon::services::ServiceLayout;

    let runtime = tempfile::tempdir().unwrap();
    let home = tempfile::tempdir().unwrap();
    let work = tempfile::tempdir().unwrap();
    let services = home.path().join("services");
    nexcab_platform::paths::ensure_directory(
        &services,
        nexcab_platform::paths::DirectoryPolicy::NotGroupOrWorldWritable,
    )
    .unwrap();
    let registry = Arc::new(
        ServiceRegistry::open_with_layout(&services, 16, ServiceLayout::Tree)
            .unwrap()
            .0,
    );
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab/admin.sock"));
    let server =
        AdminServer::bind_with_services(&endpoint, sample_status(), Arc::clone(&registry)).unwrap();
    let source_dir = work.path().join("local");
    fs::create_dir(&source_dir).unwrap();
    let source = source_dir.join("original.toml");
    let explicit_source = source_dir.join("--name.toml");
    fs::write(&source, WEB).unwrap();
    fs::write(&explicit_source, WEB).unwrap();

    let invalid = run_cli(
        runtime.path(),
        &[
            "service",
            "add",
            source.to_str().unwrap(),
            "--group",
            "one/../two",
        ],
    );
    assert_eq!(invalid.status.code(), Some(2));
    let added = run_cli_with_server(
        &server,
        runtime.path(),
        &[
            "service",
            "add",
            explicit_source.to_str().unwrap(),
            "--group",
            "llm/deep/web",
        ],
    );
    assert_eq!(added.status.code(), Some(0), "{}", added.stderr);
    assert_eq!(
        fs::read_to_string(services.join("llm/deep/web.toml")).unwrap(),
        WEB
    );
    let group = run_cli_with_server(&server, runtime.path(), &["services", "llm/deep/web"]);
    assert_eq!(group.status.code(), Some(0), "{}", group.stderr);
    assert!(group.stdout.contains("llm/deep/web"));
    assert!(registry.current_snapshot().group("original").is_none());
    assert!(registry.current_snapshot().group("--name").is_none());

    let removed = run_cli_with_server(
        &server,
        runtime.path(),
        &["service", "remove", "llm/deep/web"],
    );
    assert_eq!(removed.status.code(), Some(0), "{}", removed.stderr);
    let default = run_cli_with_server(
        &server,
        runtime.path(),
        &["service", "add", source.to_str().unwrap()],
    );
    assert_eq!(default.status.code(), Some(0), "{}", default.stderr);
    assert_eq!(
        fs::read_to_string(services.join("original.toml")).unwrap(),
        WEB
    );
    assert!(!services.join("local").exists());
}
