#![cfg(unix)]

//! CLI integration tests for CAB-007 service registration commands.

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
        schema_version: 1,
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
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve cli connection"));
        let run = run_cli(runtime, args);
        let served = handle.join().expect("server thread panicked");
        assert_eq!(served, 1, "CLI command should send one request: {args:?}");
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
        .expect("bind admin server");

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
        "snapshot_version: 1\n\
group: web (Web) visibility=shared enabled=true\n  \
entry: api (Web API) endpoint_type=http_path endpoint=/web/ upstream=http://127.0.0.1:8080/v1/ visibility=shared auth=false\n"
    );
    assert_eq!(listed.stderr, "");

    let shown = run_cli_with_server(&server, runtime.path(), &["service", "show", "web"]);
    assert_eq!(shown.status.code(), Some(0));
    assert!(shown.stdout.starts_with("snapshot_version: 1\n"));
    assert!(shown.stdout.contains("group: web (Web)"));
    assert!(shown.stdout.contains("upstream=http://127.0.0.1:8080/v1/"));

    fs::write(&web_path, WEB_UPDATED).expect("write updated web file");
    let updated = run_cli_with_server(
        &server,
        runtime.path(),
        &["service", "update", web_path.to_str().unwrap()],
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
    assert!(listed.stdout.contains("endpoint=/web2/"));

    let disabled = run_cli_with_server(&server, runtime.path(), &["service", "disable", "web"]);
    assert_eq!(disabled.status.code(), Some(0));
    assert_eq!(
        disabled.stdout,
        "snapshot_version: 3\nnotification: enqueued\n"
    );
    let listed = run_cli_with_server(&server, runtime.path(), &["service", "list"]);
    assert!(
        listed
            .stdout
            .contains("group: web (Web 2) visibility=shared enabled=false")
    );

    let enabled = run_cli_with_server(&server, runtime.path(), &["service", "enable", "web"]);
    assert_eq!(enabled.status.code(), Some(0));
    assert_eq!(
        enabled.stdout,
        "snapshot_version: 4\nnotification: enqueued\n"
    );
    let listed = run_cli_with_server(&server, runtime.path(), &["service", "list"]);
    assert!(
        listed
            .stdout
            .contains("group: web (Web 2) visibility=shared enabled=true")
    );

    let removed = run_cli_with_server(&server, runtime.path(), &["service", "remove", "web"]);
    assert_eq!(removed.status.code(), Some(0));
    assert_eq!(
        removed.stdout,
        "snapshot_version: 5\nnotification: enqueued\n"
    );
    let listed = run_cli_with_server(&server, runtime.path(), &["service", "list"]);
    assert_eq!(listed.stdout, "snapshot_version: 5\n");

    fs::write(services_dir.join("extra.toml"), WEB).expect("write external service file");
    let reloaded = run_cli_with_server(&server, runtime.path(), &["reload"]);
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
        (&["service", "update"][..], "requires a TOML file path"),
        (&["service", "remove"][..], "requires a service group id"),
        (&["service", "enable"][..], "requires a service group id"),
        (&["service", "disable"][..], "requires a service group id"),
        (&["service", "show"][..], "requires a service group id"),
        (
            &["service", "list", "extra"][..],
            "unexpected extra arguments",
        ),
        (&["reload", "extra"][..], "unexpected extra arguments"),
        (&["service", "bogus"][..], "unknown service subcommand"),
        (&["service", "add", "not_toml.txt"][..], ".toml extension"),
        (
            &["service", "update", "not_toml.txt"][..],
            ".toml extension",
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
        .expect("bind admin server");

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
    let shown = run_cli_with_server(&server, runtime.path(), &["service", "show", "web"]);
    assert!(shown.stdout.starts_with("snapshot_version: 1\n"));
    assert!(shown.stdout.contains("endpoint=/web/"));

    let reloaded = run_cli_with_server(&server, runtime.path(), &["reload"]);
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
