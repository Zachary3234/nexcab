//! CLI tests for node invite/link/unlink commands (CAB-009).

#![cfg(unix)]

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::thread;

use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminErrorCode, AdminProtocolVersion, AdminRequest, AdminRequestBody,
    AdminResponse, AdminResponseBody, NodeConnectionState, NodeDetailView, NodeGrantView,
    NodeInviteResult, NodeOfflineReason, NodeOperationView, NodeRelationView, NodeSummaryView,
    decode_request, encode_response,
};
use nexcab_protocol::frame::{read_frame, write_frame};

struct CliRun {
    status: ExitStatus,
    stdout: String,
    stderr: String,
}

fn endpoint_path(runtime_dir: &Path) -> std::path::PathBuf {
    runtime_dir.join("nexcab").join("admin.sock")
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

fn run_cli_against<F>(handler: F, args: &[&str]) -> CliRun
where
    F: FnOnce(&mut UnixStream) + Send,
{
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let endpoint = endpoint_path(runtime.path());
    std::fs::create_dir_all(endpoint.parent().expect("parent")).expect("endpoint dir");
    let listener = std::os::unix::net::UnixListener::bind(&endpoint).expect("bind fake server");
    thread::scope(|scope| {
        let handle = scope.spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            handler(&mut stream);
        });
        let run = run_cli(runtime.path(), args);
        handle.join().expect("fake server thread");
        run
    })
}

fn read_request(stream: &mut UnixStream) -> AdminRequest {
    let payload = read_frame(stream).expect("frame").expect("payload");
    decode_request(&payload).expect("decode request")
}

fn respond(stream: &mut UnixStream, response: &AdminResponse) {
    let payload = encode_response(response).expect("encode response");
    write_frame(stream, &payload).expect("write response");
}

fn node_id(c: char) -> String {
    c.to_string().repeat(64)
}

#[test]
fn invite_command_sends_request_and_prints_token_metadata() {
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(request.protocol, ADMIN_PROTOCOL_VERSION);
            assert_eq!(
                request.body,
                AdminRequestBody::Invite {
                    mode: "mutual".to_owned(),
                    ttl_secs: 120,
                }
            );
            respond(
                stream,
                &AdminResponse {
                    protocol: ADMIN_PROTOCOL_VERSION,
                    body: AdminResponseBody::Invite {
                        invite: NodeInviteResult {
                            token: "v1:token".to_owned(),
                            mode: "mutual".to_owned(),
                            expires_at: 1234567890,
                            issuer: node_id('a'),
                        },
                    },
                },
            );
        },
        &["invite", "--mode", "mutual", "--ttl", "120"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert!(run.stdout.contains("token: v1:token"));
    assert!(run.stdout.contains("mode: mutual"));
    assert!(run.stdout.contains("expires_at: 1234567890"));
    assert!(run.stdout.contains(&format!("issuer: {}", node_id('a'))));
}

#[test]
fn link_command_sends_request_and_prints_operation() {
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(
                request.body,
                AdminRequestBody::Link {
                    address: "127.0.0.1:5022".to_owned(),
                    token: "v1:token".to_owned(),
                    pin: "SHA256:pin".to_owned(),
                }
            );
            respond(
                stream,
                &AdminResponse {
                    protocol: ADMIN_PROTOCOL_VERSION,
                    body: AdminResponseBody::Linked {
                        operation: NodeOperationView {
                            operation_id: "op-1".to_owned(),
                            mode: "outbound".to_owned(),
                            state: "committed".to_owned(),
                            grants: vec![NodeGrantView {
                                caller: node_id('b'),
                                owner: node_id('a'),
                                grant_id: node_id('1'),
                                state: "committed".to_owned(),
                            }],
                        },
                    },
                },
            );
        },
        &[
            "link",
            "127.0.0.1:5022",
            "--token",
            "v1:token",
            "--pin",
            "SHA256:pin",
        ],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert!(run.stdout.contains("operation_id: op-1"));
    assert!(run.stdout.contains("state: committed"));
    assert!(run.stdout.contains("grant: caller="));
}

#[test]
fn unlink_command_sends_request_and_prints_revoked_edges() {
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(
                request.body,
                AdminRequestBody::Unlink {
                    peer: node_id('b'),
                    direction: Some("outbound".to_owned()),
                }
            );
            respond(
                stream,
                &AdminResponse {
                    protocol: ADMIN_PROTOCOL_VERSION,
                    body: AdminResponseBody::Unlinked {
                        revoked: vec![NodeRelationView {
                            peer: node_id('b'),
                            direction: "outbound".to_owned(),
                            state: "revoked".to_owned(),
                            epoch: 3,
                            grant_id: node_id('2'),
                            operation_id: "op-1".to_owned(),
                        }],
                    },
                },
            );
        },
        &["unlink", &node_id('b'), "--direction", "outbound"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert!(run.stdout.contains("direction=outbound"));
    assert!(run.stdout.contains("state=revoked"));
    assert!(run.stdout.contains("epoch=3"));
}

#[test]
fn node_list_prints_only_safe_fields_and_handles_empty_list() {
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(request.protocol, ADMIN_PROTOCOL_VERSION);
            assert_eq!(request.body, AdminRequestBody::NodeList);
            respond(
                stream,
                &AdminResponse {
                    protocol: ADMIN_PROTOCOL_VERSION,
                    body: AdminResponseBody::NodeList {
                        nodes: vec![
                            NodeSummaryView {
                                node_id: node_id('b'),
                                name: Some("node-b".to_owned()),
                                state: NodeConnectionState::Online,
                                offline_reason: None,
                            },
                            NodeSummaryView {
                                node_id: node_id('c'),
                                name: None,
                                state: NodeConnectionState::Offline,
                                offline_reason: Some(NodeOfflineReason::DialFailed),
                            },
                            NodeSummaryView {
                                node_id: node_id('d'),
                                name: None,
                                state: NodeConnectionState::Unavailable,
                                offline_reason: None,
                            },
                            NodeSummaryView {
                                node_id: node_id('e'),
                                name: None,
                                state: NodeConnectionState::Connecting,
                                offline_reason: None,
                            },
                        ],
                    },
                },
            );
        },
        &["node", "list"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert_eq!(
        run.stdout,
        format!(
            "node: {} name=node-b state=online offline_reason=-\n\
             node: {} name=- state=offline offline_reason=dial_failed\n\
             node: {} name=- state=unavailable offline_reason=-\n\
             node: {} name=- state=connecting offline_reason=-\n",
            node_id('b'),
            node_id('c'),
            node_id('d'),
            node_id('e')
        )
    );

    let empty = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(request.body, AdminRequestBody::NodeList);
            respond(
                stream,
                &AdminResponse {
                    protocol: ADMIN_PROTOCOL_VERSION,
                    body: AdminResponseBody::NodeList { nodes: vec![] },
                },
            );
        },
        &["node", "list"],
    );
    assert_eq!(empty.status.code(), Some(0), "stderr: {}", empty.stderr);
    assert_eq!(empty.stdout, "");
    assert_eq!(empty.stderr, "");
}

#[test]
fn node_show_sends_full_node_id_and_prints_detail() {
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(
                request.body,
                AdminRequestBody::NodeShow { peer: node_id('b') }
            );
            respond(
                stream,
                &AdminResponse {
                    protocol: ADMIN_PROTOCOL_VERSION,
                    body: AdminResponseBody::NodeShow {
                        node: NodeDetailView {
                            node_id: node_id('b'),
                            name: Some("node-b".to_owned()),
                            state: NodeConnectionState::Offline,
                            offline_reason: Some(NodeOfflineReason::SessionClosed),
                        },
                    },
                },
            );
        },
        &["node", "show", &node_id('b')],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert_eq!(
        run.stdout,
        format!(
            "node_id: {}\nname: node-b\nstate: offline\noffline_reason: session_closed\n",
            node_id('b')
        )
    );
}

#[test]
fn node_show_reports_not_found_and_old_daemon_rejection_with_exit_five() {
    let missing = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(
                request.body,
                AdminRequestBody::NodeShow { peer: node_id('b') }
            );
            respond(
                stream,
                &AdminResponse::error(
                    ADMIN_PROTOCOL_VERSION,
                    AdminErrorCode::NodeNotFound,
                    "no active relation for peer",
                ),
            );
        },
        &["node", "show", &node_id('b')],
    );
    assert_eq!(missing.status.code(), Some(5), "stderr: {}", missing.stderr);
    assert_eq!(missing.stdout, "");
    assert_eq!(missing.stderr, "nexcab: node not found (node_not_found)\n");
    assert!(!missing.stderr.contains(&node_id('b')));
    assert!(!missing.stderr.contains("no active relation"));

    // A daemon that negotiated the older 1.2 minor rejects node queries.
    let old_daemon = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(request.body, AdminRequestBody::NodeList);
            respond(
                stream,
                &AdminResponse::error(
                    AdminProtocolVersion::new(1, 2),
                    AdminErrorCode::UnsupportedRequest,
                    "management request requires protocol minor 3, negotiated 1.2",
                ),
            );
        },
        &["node", "list"],
    );
    assert_eq!(
        old_daemon.status.code(),
        Some(5),
        "stderr: {}",
        old_daemon.stderr
    );
    assert_eq!(old_daemon.stdout, "");
    assert!(old_daemon.stderr.contains("unsupported_request"));
}

#[test]
fn node_commands_never_echo_raw_server_errors() {
    let peer = node_id('a');
    for (args, expected) in [
        (
            vec!["node", "list"],
            "nexcab: node diagnostics are unavailable (internal)\n",
        ),
        (
            vec!["node", "show", peer.as_str()],
            "nexcab: node diagnostics are unavailable (internal)\n",
        ),
    ] {
        let run = run_cli_against(
            |stream| {
                let request = read_request(stream);
                assert_eq!(request.protocol, ADMIN_PROTOCOL_VERSION);
                respond(
                    stream,
                    &AdminResponse::error(
                        ADMIN_PROTOCOL_VERSION,
                        AdminErrorCode::Internal,
                        "RAW_DIAGNOSTIC_MARKER",
                    ),
                );
            },
            &args,
        );
        assert_eq!(run.status.code(), Some(5), "args {args:?}: {}", run.stderr);
        assert!(run.stdout.is_empty());
        assert_eq!(run.stderr, expected, "args {args:?}");
        assert!(!run.stderr.contains("RAW_DIAGNOSTIC_MARKER"));
    }

    let oversized = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(request.body, AdminRequestBody::NodeList);
            respond(
                stream,
                &AdminResponse::error(
                    ADMIN_PROTOCOL_VERSION,
                    AdminErrorCode::ResponseTooLarge,
                    "RAW_DIAGNOSTIC_MARKER",
                ),
            );
        },
        &["node", "list"],
    );
    assert_eq!(
        oversized.status.code(),
        Some(5),
        "stderr: {}",
        oversized.stderr
    );
    assert_eq!(
        oversized.stderr,
        "nexcab: node list response exceeds management frame limit (response_too_large)\n"
    );
    assert!(!oversized.stderr.contains("RAW_DIAGNOSTIC_MARKER"));
}

#[test]
fn node_diagnostics_usage_errors_exit_two() {
    for args in [
        vec!["node"],
        vec!["node", "bad"],
        vec!["node", "list", "extra"],
        vec!["node", "show"],
        vec!["node", "show", &node_id('b'), "extra"],
    ] {
        let runtime = tempfile::tempdir().expect("tempdir");
        let run = run_cli(runtime.path(), &args);
        assert_eq!(run.status.code(), Some(2), "args {args:?}: {}", run.stderr);
        assert!(run.stdout.is_empty());
    }
}

#[test]
fn node_command_usage_errors_exit_two() {
    for args in [
        vec!["invite"],
        vec!["invite", "--mode", "bad"],
        vec!["invite", "--mode", "mutual", "--ttl", "zero"],
        vec!["link", "127.0.0.1:5022", "--token", "t"],
        vec![
            "link",
            "127.0.0.1:5022",
            "--token",
            "t",
            "--pin",
            "p",
            "extra",
        ],
        vec!["unlink"],
        vec!["unlink", &node_id('b'), "--direction", "sideways"],
    ] {
        let runtime = tempfile::tempdir().expect("tempdir");
        let run = run_cli(runtime.path(), &args);
        assert_eq!(run.status.code(), Some(2), "args {args:?}: {}", run.stderr);
        assert!(run.stdout.is_empty());
    }
}
