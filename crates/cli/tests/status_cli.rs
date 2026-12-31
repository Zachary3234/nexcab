#![cfg(unix)]

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::thread;

use nexcab_daemon::admin::AdminServer;
use nexcab_platform::AdminEndpoint;
use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminErrorCode, AdminProtocolVersion, AdminRequest, AdminRequestBody,
    AdminResponse, AdminResponseBody, DaemonStatus, decode_request, encode_response,
};
use nexcab_protocol::frame::{read_frame, write_frame};

fn endpoint_for(runtime_dir: &Path) -> AdminEndpoint {
    AdminEndpoint::from_path(runtime_dir.join("nexcab").join("admin.sock"))
}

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

fn success_stdout(status: &DaemonStatus) -> String {
    format!(
        "daemon: running\nsoftware_version: {}\nnode_id: {}\nschema_version: {}\n",
        status.software_version, status.node_id, status.schema_version
    )
}

/// Runs the CLI against a fake server that answers one request.
fn run_cli_against<F>(handler: F, args: &[&str]) -> CliRun
where
    F: FnOnce(&mut UnixStream) + Send,
{
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let endpoint = endpoint_for(runtime.path());
    let parent = endpoint.as_path().parent().expect("endpoint parent");
    std::fs::create_dir_all(parent).expect("create endpoint directory");
    let listener = std::os::unix::net::UnixListener::bind(endpoint.as_path()).expect("bind server");
    thread::scope(|scope| {
        let handle = scope.spawn(move || {
            let (mut stream, _address) = listener.accept().expect("accept client");
            handler(&mut stream);
        });
        let run = run_cli(runtime.path(), args);
        handle.join().expect("fake server thread panicked");
        run
    })
}

fn read_request_payload(stream: &mut UnixStream) -> AdminRequest {
    let payload = read_frame(stream)
        .expect("read request frame")
        .expect("request frame present");
    decode_request(&payload).expect("valid request")
}

fn respond(stream: &mut UnixStream, response: &AdminResponse) {
    let payload = encode_response(response).expect("encode response");
    write_frame(stream, &payload).expect("write response");
}

#[test]
fn status_reports_running_daemon_reproducibly() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let endpoint = endpoint_for(runtime.path());
    let status = sample_status();
    let server = AdminServer::bind(&endpoint, status.clone()).expect("bind admin server");

    thread::scope(|scope| {
        let handle = scope.spawn(|| {
            for _ in 0..2 {
                server.serve_one().expect("serve connection");
            }
        });
        let first = run_cli(runtime.path(), &["status"]);
        let second = run_cli(runtime.path(), &["status"]);
        handle.join().expect("server thread panicked");

        assert_eq!(first.status.code(), Some(0));
        assert_eq!(first.stdout, success_stdout(&status));
        assert_eq!(first.stderr, "");
        assert_eq!(second.status.code(), Some(0));
        assert_eq!(second.stdout, first.stdout);
        assert_eq!(second.stderr, "");
    });
}

#[test]
fn status_reports_not_running_when_no_daemon_listens() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let run = run_cli(runtime.path(), &["status"]);
    assert_eq!(run.status.code(), Some(3));
    assert_eq!(run.stdout, "");
    assert!(
        run.stderr.contains("daemon is not running"),
        "unexpected stderr: {}",
        run.stderr
    );
}

#[test]
fn status_reports_not_running_for_stale_socket() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let endpoint = endpoint_for(runtime.path());
    std::fs::create_dir_all(endpoint.as_path().parent().expect("parent"))
        .expect("create endpoint directory");
    let listener =
        std::os::unix::net::UnixListener::bind(endpoint.as_path()).expect("bind stale listener");
    drop(listener);

    let run = run_cli(runtime.path(), &["status"]);
    assert_eq!(run.status.code(), Some(3));
    assert_eq!(run.stdout, "");
    assert!(
        run.stderr.contains("daemon is not running"),
        "unexpected stderr: {}",
        run.stderr
    );
}

#[test]
fn status_reports_incompatible_version_from_error_response() {
    let run = run_cli_against(
        |stream| {
            let request = read_request_payload(stream);
            assert_eq!(request.protocol, ADMIN_PROTOCOL_VERSION);
            assert_eq!(request.body, AdminRequestBody::Status);
            let response = AdminResponse::error(
                AdminProtocolVersion::new(2, 0),
                AdminErrorCode::IncompatibleVersion,
                "incompatible management protocol version: daemon 2.0, client 1.4",
            );
            respond(stream, &response);
        },
        &["status"],
    );
    assert_eq!(run.status.code(), Some(4));
    assert_eq!(run.stdout, "");
    assert!(
        run.stderr.contains(&format!(
            "incompatible management protocol version (client {ADMIN_PROTOCOL_VERSION}, daemon 2.0)"
        )),
        "unexpected stderr: {}",
        run.stderr
    );
}

#[test]
fn status_reports_incompatible_version_from_response_envelope() {
    let run = run_cli_against(
        |stream| {
            let _request = read_request_payload(stream);
            let response = AdminResponse {
                protocol: AdminProtocolVersion::new(2, 1),
                body: AdminResponseBody::Status {
                    status: sample_status(),
                },
            };
            respond(stream, &response);
        },
        &["status"],
    );
    assert_eq!(run.status.code(), Some(4));
    assert_eq!(run.stdout, "");
    assert!(
        run.stderr.contains(&format!(
            "incompatible management protocol version (client {ADMIN_PROTOCOL_VERSION}, daemon 2.1)"
        )),
        "unexpected stderr: {}",
        run.stderr
    );
}

#[test]
fn status_reports_request_failure_for_server_error_response() {
    let run = run_cli_against(
        |stream| {
            let _request = read_request_payload(stream);
            let response = AdminResponse::error(
                ADMIN_PROTOCOL_VERSION,
                AdminErrorCode::Internal,
                "status unavailable",
            );
            respond(stream, &response);
        },
        &["status"],
    );
    assert_eq!(run.status.code(), Some(5));
    assert_eq!(run.stdout, "");
    assert!(
        run.stderr.contains("admin request failed")
            && run.stderr.contains("internal")
            && run.stderr.contains("status unavailable"),
        "unexpected stderr: {}",
        run.stderr
    );
}

#[test]
fn status_reports_request_failure_when_server_closes_connection() {
    let run = run_cli_against(
        |stream| {
            let _request = read_request_payload(stream);
            // Drop the connection without sending a response.
        },
        &["status"],
    );
    assert_eq!(run.status.code(), Some(5));
    assert_eq!(run.stdout, "");
    assert!(
        run.stderr.contains("admin request failed") && run.stderr.contains("closed the connection"),
        "unexpected stderr: {}",
        run.stderr
    );
}

#[test]
fn status_reports_request_failure_for_malformed_response() {
    let run = run_cli_against(
        |stream| {
            let _request = read_request_payload(stream);
            write_frame(stream, b"not-a-management-response").expect("write malformed response");
        },
        &["status"],
    );
    assert_eq!(run.status.code(), Some(5));
    assert_eq!(run.stdout, "");
    assert!(
        run.stderr.contains("admin request failed") && run.stderr.contains("decode error"),
        "unexpected stderr: {}",
        run.stderr
    );
}

#[test]
fn status_reports_request_failure_for_unexpected_response() {
    let run = run_cli_against(
        |stream| {
            let _request = read_request_payload(stream);
            let response = AdminResponse {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminResponseBody::Pong,
            };
            respond(stream, &response);
        },
        &["status"],
    );
    assert_eq!(run.status.code(), Some(5));
    assert_eq!(run.stdout, "");
    assert!(
        run.stderr.contains("admin request failed") && run.stderr.contains("unexpected response"),
        "unexpected stderr: {}",
        run.stderr
    );
}

#[test]
fn status_reports_request_failure_when_runtime_dir_is_missing() {
    let output = Command::new(env!("CARGO_BIN_EXE_nexcab"))
        .env_remove("XDG_RUNTIME_DIR")
        .arg("status")
        .output()
        .expect("run nexcab");
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert_eq!(output.status.code(), Some(5));
    assert_eq!(stdout, "");
    assert!(
        stderr.contains("admin request failed") && stderr.contains("XDG_RUNTIME_DIR"),
        "unexpected stderr: {stderr}"
    );
}

#[test]
fn version_help_and_usage_outputs_and_exit_codes() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");

    let version = run_cli(runtime.path(), &["--version"]);
    assert_eq!(version.status.code(), Some(0));
    assert_eq!(
        version.stdout,
        format!("nexcab {}\n", nexcab_platform::SOFTWARE_VERSION)
    );
    assert_eq!(version.stderr, "");

    let help = run_cli(runtime.path(), &["--help"]);
    assert_eq!(help.status.code(), Some(0));
    assert!(help.stdout.contains("Usage: nexcab status"));
    for usage in [
        "nexcab nodes [PEER]",
        "nexcab node list [PEER]",
        "nexcab services [TARGET]",
        "nexcab service list [TARGET]",
    ] {
        assert!(help.stdout.contains(usage), "missing usage: {usage}");
    }
    assert!(!help.stdout.contains("node show"));
    assert!(!help.stdout.contains("service show"));
    for detail in [
        "--token <TOKEN>",
        "service set <NODE:ENTRY>",
        "--archive <FILE>",
    ] {
        assert!(
            !help.stdout.contains(detail),
            "group detail in overview: {detail}"
        );
    }
    assert_eq!(help.stderr, "");

    for group in ["node", "service", "update"] {
        assert!(help.stdout.contains(&format!("nexcab {group} --help")));
    }
    for args in [&[][..], &["-h"]] {
        let run = run_cli(runtime.path(), args);
        assert_eq!(run.status.code(), Some(0));
        assert_eq!(run.stdout, help.stdout);
        assert!(run.stderr.is_empty());
    }
}

#[test]
fn group_help_is_local_and_specific_to_the_group() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    for (group, example, unrelated) in [
        ("node", "nexcab node alias <PEER>", "service set"),
        (
            "service",
            "nexcab service set <NODE:ENTRY> --port <PORT|auto>",
            "node invite",
        ),
    ] {
        let long = run_cli(runtime.path(), &[group, "--help"]);
        let short = run_cli(runtime.path(), &[group, "-h"]);
        for run in [&long, &short] {
            assert_eq!(run.status.code(), Some(0), "{group}");
            assert!(run.stderr.is_empty(), "{group}");
            assert!(run.stdout.starts_with(&format!("Usage: nexcab {group} ")));
            assert!(run.stdout.contains(example));
            assert!(!run.stdout.contains(unrelated));
        }
        assert_eq!(long.stdout, short.stdout);
        let alias = if group == "node" { "nodes" } else { "services" };
        for switch in ["--help", "-h"] {
            for args in [&[alias, switch][..], &[group, "list", switch][..]] {
                let run = run_cli(runtime.path(), args);
                assert_eq!(run.status.code(), Some(0), "{args:?}");
                assert_eq!(run.stdout, long.stdout, "{args:?}");
                assert!(run.stderr.is_empty(), "{args:?}");
            }
        }
        if group == "service" {
            for usage in [
                "service <TARGET>",
                "service --node",
                "service --group",
                "service --local",
                "service --entry",
                "service tcp",
            ] {
                assert!(!long.stdout.contains(usage), "obsolete usage: {usage}");
            }
            assert!(
                long.stdout
                    .contains("service add ./--name.toml --group name")
            );
            assert!(long.stdout.contains("service list --local"));
            assert!(long.stdout.contains("service list --entry <NODE:ENTRY>"));
        }
    }
}

#[test]
fn usage_errors_show_only_the_reason_and_the_relevant_help_command() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    for (args, reason, command) in [
        (&["bogus"][..], "unknown command or option: bogus", "nexcab"),
        (&["status", "extra"], "unexpected extra arguments", "nexcab"),
        (&["--help", "extra"], "unexpected extra arguments", "nexcab"),
        (&["node"], "missing node subcommand", "nexcab node"),
        (
            &["node", "bad\nname"],
            "unknown node subcommand: bad name",
            "nexcab node",
        ),
        (
            &["node", "-h", "extra"],
            "unexpected extra arguments",
            "nexcab node",
        ),
        (
            &["nodes", "one", "two"],
            "unexpected extra arguments",
            "nexcab node",
        ),
        (&["service"], "missing service subcommand", "nexcab service"),
        (
            &["service", "add"],
            "service add requires a TOML file path",
            "nexcab service",
        ),
        (
            &["service", "--help", "extra"],
            "unexpected extra arguments",
            "nexcab service",
        ),
        (
            &["services", "one", "two"],
            "unexpected extra arguments",
            "nexcab service",
        ),
    ] {
        let run = run_cli(runtime.path(), args);
        assert_eq!(run.status.code(), Some(2), "{args:?}");
        assert!(run.stdout.is_empty(), "{args:?}");
        assert_eq!(
            run.stderr,
            format!("nexcab: {reason}\nRun '{command} --help' for usage.\n"),
            "{args:?}"
        );
    }
}

#[test]
fn command_groups_and_missing_option_values_fail_before_connecting() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    for (args, reason) in [
        (&["service", "web"][..], "unknown service subcommand: web"),
        (
            &["service", "nas:web"],
            "unknown service subcommand: nas:web",
        ),
        (
            &["service", "--node", "nas"],
            "unknown service subcommand: --node",
        ),
        (
            &["service", "--group", "nas:tools"],
            "unknown service subcommand: --group",
        ),
        (
            &["service", "list", "--node", "--help"],
            "--node requires a node reference",
        ),
        (
            &["service", "--local"],
            "unknown service subcommand: --local",
        ),
        (
            &["service", "--entry", "nas:web"],
            "unknown service subcommand: --entry",
        ),
        (
            &["service", "list", "--local", "web"],
            "unexpected extra arguments",
        ),
        (
            &["services", "--node", "--local"],
            "--node requires a node reference",
        ),
        (
            &["services", "--node", "--entry"],
            "--node requires a node reference",
        ),
        (&["services", "--entry"], "--entry requires NODE:ENTRY"),
        (
            &["services", "--entry", "--local"],
            "--entry requires NODE:ENTRY",
        ),
        (
            &["services", "--entry", "nas:web", "--local"],
            "unexpected extra arguments",
        ),
        (
            &["services", "web", "--entry", "nas:web"],
            "unexpected extra arguments",
        ),
        (
            &["services", "--group", "-h"],
            "--group requires NODE:GROUP",
        ),
        (
            &["service", "add", "--group"],
            "--group requires a service group id",
        ),
        (
            &["service", "add", "web.toml", "--group", "--help"],
            "--group requires a service group id",
        ),
        (
            &["service", "remove", "--help"],
            "service remove requires a service group id",
        ),
        (
            &["node", "invite", "--mode", "--help"],
            "node invite --mode requires a value",
        ),
        (
            &[
                "node",
                "join",
                "127.0.0.1:12345",
                "--pin",
                "SHA256:fixture",
                "--token",
                "-h",
            ],
            "node join --token requires a value",
        ),
        (
            &["node", "revoke", "nas", "--direction", "--help"],
            "node revoke --direction requires a value",
        ),
        (
            &["node", "address", "nas", "-h"],
            "invalid node address arguments",
        ),
    ] {
        let run = run_cli(runtime.path(), args);
        assert_eq!(run.status.code(), Some(2), "{args:?}: {}", run.stderr);
        assert!(run.stdout.is_empty(), "{args:?}");
        assert!(run.stderr.contains(reason), "{args:?}: {}", run.stderr);
    }
}

#[test]
fn service_add_accepts_prefixed_filename_with_explicit_group() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let run = run_cli(
        runtime.path(),
        &["service", "add", "./--name.toml", "--group", "name"],
    );
    assert_eq!(run.status.code(), Some(3), "{}", run.stderr);
    assert!(run.stdout.is_empty());
}

fn flat_pong_response() -> Vec<u8> {
    let mut payload = vec![0x82];
    payload.push(0xa8);
    payload.extend_from_slice(b"protocol");
    payload.extend_from_slice(&[0x82, 0xa5]);
    payload.extend_from_slice(b"major");
    payload.push(0x01);
    payload.push(0xa5);
    payload.extend_from_slice(b"minor");
    payload.push(0x00);
    payload.push(0xa4);
    payload.extend_from_slice(b"body");
    payload.extend_from_slice(&[0x81, 0xa4]);
    payload.extend_from_slice(b"type");
    payload.push(0xa4);
    payload.extend_from_slice(b"pong");
    payload
}

#[test]
fn status_reports_incompatible_envelope_exit_four_for_flat_response() {
    let run = run_cli_against(
        |stream| {
            let _request = read_request_payload(stream);
            write_frame(stream, &flat_pong_response()).expect("write flat response");
        },
        &["status"],
    );
    assert_eq!(run.status.code(), Some(4));
    assert_eq!(run.stdout, "");
    assert_eq!(
        run.stderr,
        "nexcab: incompatible management protocol version\n"
    );
}

#[test]
fn status_reports_request_failure_for_future_minor_response() {
    let run = run_cli_against(
        |stream| {
            let _request = read_request_payload(stream);
            let response = AdminResponse {
                protocol: AdminProtocolVersion::new(1, 2),
                body: AdminResponseBody::Status {
                    status: sample_status(),
                },
            };
            respond(stream, &response);
        },
        &["status"],
    );
    assert_eq!(run.status.code(), Some(5));
    assert_eq!(run.stdout, "");
    assert!(
        run.stderr.contains("admin request failed") && run.stderr.contains("decode error"),
        "unexpected stderr: {}",
        run.stderr
    );
}
