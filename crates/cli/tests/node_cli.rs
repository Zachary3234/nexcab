//! CLI tests for node invite/join/revoke, diagnostics, and aliases (CAB-009).

#![cfg(unix)]

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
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
    run_cli_with_home(runtime_dir, None, args)
}

fn spawn_cli_with_home(
    runtime_dir: &Path,
    home_dir: Option<&Path>,
    args: &[&str],
) -> std::process::Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nexcab"));
    command
        .env("XDG_RUNTIME_DIR", runtime_dir)
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    match home_dir {
        Some(home) => {
            command.env("NEXCAB_HOME", home);
        }
        None => {
            command.env_remove("NEXCAB_HOME");
        }
    }
    command.spawn().expect("spawn nexcab")
}

fn wait_cli(child: std::process::Child) -> CliRun {
    let output = child.wait_with_output().expect("wait nexcab");
    CliRun {
        status: output.status,
        stdout: String::from_utf8(output.stdout).expect("utf8 stdout"),
        stderr: String::from_utf8(output.stderr).expect("utf8 stderr"),
    }
}

fn run_cli_with_home(runtime_dir: &Path, home_dir: Option<&Path>, args: &[&str]) -> CliRun {
    wait_cli(spawn_cli_with_home(runtime_dir, home_dir, args))
}

fn run_cli_against<F>(handler: F, args: &[&str]) -> CliRun
where
    F: FnOnce(&mut UnixStream) + Send,
{
    // Isolate the alias home so non-full reference resolution never touches
    // the real user home during tests.
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    run_cli_against_home(handler, Some(&home), args)
}

fn run_cli_against_home<F>(handler: F, home_dir: Option<&Path>, args: &[&str]) -> CliRun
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
        let run = run_cli_with_home(runtime.path(), home_dir, args);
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
        &["node", "invite", "--mode", "mutual", "--ttl", "120"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert!(run.stdout.contains("token: v1:token"));
    assert!(run.stdout.contains("mode: mutual"));
    assert!(run.stdout.contains("expires_at: 1234567890"));
    assert!(run.stdout.contains(&format!("issuer: {}", node_id('a'))));
}

#[test]
fn join_command_sends_request_and_prints_operation() {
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
            "node",
            "join",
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
fn revoke_command_sends_request_and_prints_revoked_edges() {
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
        &["node", "revoke", &node_id('b'), "--direction", "outbound"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert!(run.stdout.contains("direction=outbound"));
    assert!(run.stdout.contains("state=revoked"));
    assert!(run.stdout.contains("epoch=3"));
}

#[test]
fn node_list_and_nodes_show_aliases_only_for_daemon_nodes() {
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    for (id, alias) in [
        (node_id('b'), "old"),
        (node_id('f'), "local-only"),
        (node_id('b'), "Local-B.Home"),
    ] {
        let set = run_cli_with_home(runtime.path(), Some(&home), &["node", "alias", &id, alias]);
        assert_eq!(set.status.code(), Some(0), "{}", set.stderr);
    }

    for args in [&["node", "list"][..], &["nodes"][..]] {
        let run = run_cli_against_home(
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
                                summary('d', None),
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
                expect_no_more_requests(stream);
            },
            Some(&home),
            args,
        );
        assert_eq!(run.status.code(), Some(0), "args {args:?}: {}", run.stderr);
        assert!(run.stderr.is_empty());
        assert_eq!(
            run.stdout,
            format!(
                "node: {} name=node-b alias=Local-B.Home state=online offline_reason=-\n\
                 node: {} name=- alias=- state=offline offline_reason=dial_failed\n\
                 node: {} name=- alias=- state=unavailable offline_reason=-\n\
                 node: {} name=- alias=- state=connecting offline_reason=-\n",
                node_id('b'),
                node_id('c'),
                node_id('d'),
                node_id('e')
            )
        );

        let empty = run_cli_against_home(
            |stream| {
                respond_node_list(stream, vec![]);
                expect_no_more_requests(stream);
            },
            Some(&home),
            args,
        );
        assert_eq!(
            empty.status.code(),
            Some(0),
            "args {args:?}: {}",
            empty.stderr
        );
        assert!(empty.stdout.is_empty());
        assert!(empty.stderr.is_empty());
    }
}

#[test]
fn node_detail_sends_full_node_id_and_prints_detail() {
    let peer = node_id('b');
    let home = tempfile::tempdir().expect("home temp dir");
    for args in [&["node", "list", &peer][..], &["nodes", &peer][..]] {
        let run = run_cli_against_home(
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
                expect_no_more_requests(stream);
            },
            Some(home.path()),
            args,
        );
        assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
        assert_eq!(
            run.stdout,
            format!(
                "node_id: {peer}\nname: node-b\nstate: offline\noffline_reason: session_closed\n"
            )
        );
        assert!(run.stderr.is_empty());
    }
    assert!(!home.path().join("aliases.lock").exists());
}

#[test]
fn node_detail_reports_not_found_and_old_daemon_rejection_with_exit_five() {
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
        &["node", "list", &node_id('b')],
    );
    assert_eq!(missing.status.code(), Some(5), "stderr: {}", missing.stderr);
    assert_eq!(missing.stdout, "");
    assert_eq!(missing.stderr, "nexcab: node not found (node_not_found)\n");
    assert!(!missing.stderr.contains(&node_id('b')));
    assert!(!missing.stderr.contains("no active relation"));

    // A same-major response with a non-zero minor is a protocol/decode
    // failure for this 1.0 client; it is never inferred as a supported feature.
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
    assert_eq!(
        old_daemon.stderr,
        "nexcab: admin request failed: admin client decode error: invalid management protocol message\n"
    );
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
            vec!["node", "list", peer.as_str()],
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
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home = tempfile::tempdir().expect("home temp dir");
    let peer = node_id('b');
    let listener = RecordingListener::spawn(runtime.path());
    let cases: &[&[&str]] = &[
        &["node"],
        &["node", "bad"],
        &["node", "show"],
        &["node", "show", &peer],
        &["node", "list", ""],
        &["nodes", ""],
        &["node", "list", "bad\tref"],
        &["nodes", "bad\tref"],
        &["node", "list", &peer, "extra"],
        &["nodes", &peer, "extra"],
    ];
    for args in cases {
        let run = run_cli_with_home(runtime.path(), Some(home.path()), args);
        assert_eq!(run.status.code(), Some(2), "args {args:?}: {}", run.stderr);
        assert!(run.stdout.is_empty(), "args {args:?}");
    }
    assert_eq!(listener.connection_count(), 0);
    assert!(!home.path().join("aliases.lock").exists());
    assert!(!home.path().join("aliases.toml").exists());
}

#[test]
fn node_command_usage_errors_exit_two() {
    for args in [
        vec!["node", "invite", "--mode", "bad"],
        vec!["node", "invite", "--mode", "mutual", "--ttl", "zero"],
        vec!["node", "invite", "--ttl", "0"],
        vec!["node", "invite", "--ttl", "3601"],
        vec!["node", "join", "127.0.0.1:5022", "--token", "t"],
        vec![
            "node",
            "join",
            "127.0.0.1:5022",
            "--token",
            "t",
            "--pin",
            "p",
            "extra",
        ],
        vec!["node", "revoke"],
        vec!["node", "revoke", &node_id('b'), "--direction", "sideways"],
    ] {
        let runtime = tempfile::tempdir().expect("tempdir");
        let run = run_cli(runtime.path(), &args);
        assert_eq!(run.status.code(), Some(2), "args {args:?}: {}", run.stderr);
        assert!(run.stdout.is_empty());
    }
}

fn summary(id: char, name: Option<&str>) -> NodeSummaryView {
    NodeSummaryView {
        node_id: node_id(id),
        name: name.map(str::to_owned),
        state: NodeConnectionState::Unavailable,
        offline_reason: None,
    }
}

fn respond_node_list(stream: &mut UnixStream, nodes: Vec<NodeSummaryView>) {
    let request = read_request(stream);
    assert_eq!(request.body, AdminRequestBody::NodeList);
    respond(
        stream,
        &AdminResponse {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminResponseBody::NodeList { nodes },
        },
    );
}

fn expect_no_more_requests(stream: &mut UnixStream) {
    assert!(
        read_frame(stream).expect("read trailing request").is_none(),
        "unexpected request after the read-only node list"
    );
}

#[test]
fn node_detail_resolves_display_name_and_short_id_to_full_node_id() {
    let cases: &[(&[&str], &str)] = &[
        (&["node", "list", "gpu-01"], "gpu-01"),
        (&["nodes", "aaaaaaaa"], "gpu-01"),
        (&["node", "list", "list"], "list"),
        (&["nodes", "list"], "list"),
        (&["node", "list", "show"], "show"),
        (&["nodes", "show"], "show"),
    ];
    for &(args, name) in cases {
        let id_a = node_id('a');
        let run = run_cli_against(
            |stream| {
                respond_node_list(stream, vec![summary('a', Some(name)), summary('b', None)]);
                let request = read_request(stream);
                assert_eq!(
                    request.body,
                    AdminRequestBody::NodeShow { peer: node_id('a') }
                );
                respond(
                    stream,
                    &AdminResponse {
                        protocol: ADMIN_PROTOCOL_VERSION,
                        body: AdminResponseBody::NodeShow {
                            node: NodeDetailView {
                                node_id: node_id('a'),
                                name: Some(name.to_owned()),
                                state: NodeConnectionState::Online,
                                offline_reason: None,
                            },
                        },
                    },
                );
                expect_no_more_requests(stream);
            },
            args,
        );
        assert_eq!(run.status.code(), Some(0), "args {args:?}: {}", run.stderr);
        assert_eq!(
            run.stdout,
            format!("node_id: {id_a}\nname: {name}\nstate: online\noffline_reason: -\n")
        );
    }
}

#[test]
fn revoke_resolves_short_id_before_revoking() {
    let run = run_cli_against(
        |stream| {
            respond_node_list(stream, vec![summary('b', None)]);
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
        &["node", "revoke", "bbbbbbbb", "--direction", "outbound"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert!(run.stdout.contains(&format!("peer={}", node_id('b'))));
    assert!(run.stdout.contains("state=revoked"));
}

#[test]
fn ambiguous_references_are_refused_without_sending_a_mutation() {
    let colliding_ids = vec![
        NodeSummaryView {
            node_id: "abcd".to_owned() + &"1".repeat(60),
            name: None,
            state: NodeConnectionState::Unavailable,
            offline_reason: None,
        },
        NodeSummaryView {
            node_id: "abcd".to_owned() + &"2".repeat(60),
            name: None,
            state: NodeConnectionState::Unavailable,
            offline_reason: None,
        },
    ];
    let short_id = run_cli_against(
        |stream| {
            respond_node_list(stream, colliding_ids);
            expect_no_more_requests(stream);
        },
        &["node", "list", "abcd"],
    );
    assert_eq!(short_id.status.code(), Some(5), "{}", short_id.stderr);
    assert!(short_id.stdout.is_empty());
    assert_eq!(
        short_id.stderr,
        format!(
            "nexcab: ambiguous peer reference \"abcd\": matches {}, {}\n",
            "abcd".to_owned() + &"1".repeat(60),
            "abcd".to_owned() + &"2".repeat(60),
        )
    );

    let duplicate_name = run_cli_against(
        |stream| {
            respond_node_list(
                stream,
                vec![summary('a', Some("ai")), summary('b', Some("ai"))],
            );
            expect_no_more_requests(stream);
        },
        &["node", "list", "ai"],
    );
    assert_eq!(
        duplicate_name.status.code(),
        Some(5),
        "{}",
        duplicate_name.stderr
    );
    assert!(duplicate_name.stdout.is_empty());
    assert_eq!(
        duplicate_name.stderr,
        format!(
            "nexcab: ambiguous peer reference \"ai\": matches {}, {}\n",
            node_id('a'),
            node_id('b')
        )
    );
}

#[test]
fn alias_set_persists_and_resolves_across_processes() {
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let id_a = node_id('a');
    let alias_path = home.join("aliases.toml");

    // A full node id resolves without contacting the daemon.
    assert_alias(runtime.path(), &home, &id_a, "-");
    assert!(!alias_path.exists());

    let set = run_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &id_a, "list"],
    );
    assert_eq!(set.status.code(), Some(0), "{}", set.stderr);
    assert_eq!(set.stdout, format!("alias: list node_id: {id_a}\n"));
    assert_eq!(
        std::fs::read_to_string(&alias_path).expect("read alias file"),
        format!("version = 1\n\n[aliases]\n\"list\" = \"{id_a}\"\n")
    );
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&alias_path)
            .expect("alias metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    assert_alias(runtime.path(), &home, &id_a, "list");

    let queried = run_cli_against_home(
        |stream| {
            respond_node_list(stream, vec![summary('a', Some("set")), summary('b', None)]);
            expect_no_more_requests(stream);
        },
        Some(&home),
        &["node", "alias", "LiSt"],
    );
    assert_eq!(queried.status.code(), Some(0), "{}", queried.stderr);
    assert_eq!(queried.stdout, format!("alias: list node_id: {id_a}\n"));

    // A separate process resolves the persisted alias and still sends the full id.
    let shown = run_cli_against_home(
        |stream| {
            respond_node_list(stream, vec![summary('a', None), summary('b', None)]);
            let request = read_request(stream);
            assert_eq!(
                request.body,
                AdminRequestBody::NodeShow { peer: node_id('a') }
            );
            respond(
                stream,
                &AdminResponse {
                    protocol: ADMIN_PROTOCOL_VERSION,
                    body: AdminResponseBody::NodeShow {
                        node: NodeDetailView {
                            node_id: node_id('a'),
                            name: None,
                            state: NodeConnectionState::Offline,
                            offline_reason: Some(NodeOfflineReason::SessionClosed),
                        },
                    },
                },
            );
        },
        Some(&home),
        &["node", "list", "list"],
    );
    assert_eq!(shown.status.code(), Some(0), "{}", shown.stderr);
    assert!(shown.stdout.contains(&format!("node_id: {id_a}")));

    // Assigning by display name replaces the previous alias for the same node.
    let renamed = run_cli_against_home(
        |stream| {
            respond_node_list(stream, vec![summary('a', Some("set")), summary('b', None)]);
            expect_no_more_requests(stream);
        },
        Some(&home),
        &["node", "alias", "set", "nas"],
    );
    assert_eq!(renamed.status.code(), Some(0), "{}", renamed.stderr);
    assert_eq!(renamed.stdout, format!("alias: nas node_id: {id_a}\n"));
    assert_alias(runtime.path(), &home, &id_a, "nas");
    assert_eq!(
        std::fs::read_to_string(&alias_path).expect("read alias file"),
        format!("version = 1\n\n[aliases]\n\"nas\" = \"{id_a}\"\n")
    );

    // The replaced alias no longer resolves.
    let missing = run_cli_against_home(
        |stream| {
            respond_node_list(stream, vec![summary('a', None), summary('b', None)]);
            expect_no_more_requests(stream);
        },
        Some(&home),
        &["node", "list", "list"],
    );
    assert_eq!(missing.status.code(), Some(5), "{}", missing.stderr);
    assert_eq!(missing.stderr, "nexcab: peer not found: list\n");

    let cleared = run_cli_with_home(runtime.path(), Some(&home), &["node", "alias", &id_a, ""]);
    assert_eq!(cleared.status.code(), Some(0), "{}", cleared.stderr);
    assert_eq!(cleared.stdout, "alias removed: nas\n");
    assert_alias(runtime.path(), &home, &id_a, "-");
    assert_eq!(
        std::fs::read_to_string(&alias_path).expect("read alias file"),
        "version = 1\n\n[aliases]\n"
    );

    let set = run_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &id_a, "remove"],
    );
    assert_eq!(set.status.code(), Some(0), "{}", set.stderr);
    let cleared = run_cli_against_home(
        |stream| {
            respond_node_list(stream, vec![summary('a', None), summary('b', None)]);
            expect_no_more_requests(stream);
        },
        Some(&home),
        &["node", "alias", "ReMoVe", "--clear"],
    );
    assert_eq!(cleared.status.code(), Some(0), "{}", cleared.stderr);
    assert_eq!(cleared.stdout, "alias removed: remove\n");
    assert_alias(runtime.path(), &home, &id_a, "-");
    assert_eq!(
        std::fs::read_to_string(&alias_path).expect("read alias file"),
        "version = 1\n\n[aliases]\n"
    );

    let again = run_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &id_a, "--clear"],
    );
    assert_eq!(again.status.code(), Some(5), "{}", again.stderr);
    assert!(again.stdout.is_empty());
    assert_eq!(again.stderr, format!("nexcab: alias not found: {id_a}\n"));

    let missing = run_cli_against_home(
        |stream| {
            respond_node_list(stream, vec![summary('a', Some("node-a"))]);
            expect_no_more_requests(stream);
        },
        Some(&home),
        &["node", "alias", "node-a", "--clear"],
    );
    assert_eq!(missing.status.code(), Some(5), "{}", missing.stderr);
    assert!(missing.stdout.is_empty());
    assert_eq!(missing.stderr, "nexcab: alias not found: node-a\n");
}

fn assert_alias(runtime: &Path, home: &Path, id: &str, alias: &str) {
    let run = run_cli_with_home(runtime, Some(home), &["node", "alias", id]);
    assert_eq!(run.status.code(), Some(0), "{}", run.stderr);
    assert_eq!(run.stdout, format!("alias: {alias} node_id: {id}\n"));
}

#[test]
fn alias_equal_to_another_nodes_short_id_is_refused() {
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let id_a = node_id('a');
    let set = run_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &id_a, "bbbbbbbb"],
    );
    assert_eq!(set.status.code(), Some(0), "{}", set.stderr);

    let run = run_cli_against_home(
        |stream| {
            respond_node_list(
                stream,
                vec![summary('a', Some("node-a")), summary('b', Some("node-b"))],
            );
            expect_no_more_requests(stream);
        },
        Some(&home),
        &["node", "list", "bbbbbbbb"],
    );
    assert_eq!(run.status.code(), Some(5), "{}", run.stderr);
    assert!(run.stdout.is_empty());
    assert_eq!(
        run.stderr,
        format!(
            "nexcab: ambiguous peer reference \"bbbbbbbb\": matches {}, {}\n",
            node_id('a'),
            node_id('b')
        )
    );
}

#[test]
fn alias_conflict_keeps_the_existing_mapping() {
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let id_a = node_id('a');
    let id_b = node_id('b');
    let first = run_cli_with_home(runtime.path(), Some(&home), &["node", "alias", &id_a, "ai"]);
    assert_eq!(first.status.code(), Some(0), "{}", first.stderr);
    let conflict = run_cli_with_home(runtime.path(), Some(&home), &["node", "alias", &id_b, "AI"]);
    assert_eq!(conflict.status.code(), Some(5), "{}", conflict.stderr);
    assert!(conflict.stdout.is_empty());
    assert!(conflict.stderr.contains("is already assigned to node"));
    assert_alias(runtime.path(), &home, &id_a, "ai");
    assert_eq!(
        std::fs::read_to_string(home.join("aliases.toml")).expect("read alias file"),
        format!("version = 1\n\n[aliases]\n\"ai\" = \"{id_a}\"\n")
    );
}

#[test]
fn alias_write_failure_keeps_the_previous_file() {
    use std::os::unix::fs::PermissionsExt;

    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let id_a = node_id('a');
    let alias_path = home.join("aliases.toml");
    let first = run_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &id_a, "old"],
    );
    assert_eq!(first.status.code(), Some(0), "{}", first.stderr);
    let before = std::fs::read_to_string(&alias_path).expect("read before");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o500)).expect("restrict home");
    let failed = run_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &id_a, "new"],
    );
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).expect("restore home");
    assert_eq!(failed.status.code(), Some(5), "{}", failed.stderr);
    assert!(failed.stdout.is_empty());
    assert!(failed.stderr.contains("alias store I/O error"));
    assert_eq!(
        std::fs::read_to_string(&alias_path).expect("read after"),
        before
    );
    assert_alias(runtime.path(), &home, &id_a, "old");
}

#[test]
fn invalid_hostname_or_case_collision_never_yields_partial_nodes_or_rewrites_the_store() {
    let home = tempfile::tempdir().expect("home");
    let runtime = tempfile::tempdir().expect("runtime");
    let file = home.path().join("aliases.toml");
    for entries in [
        format!("nas_1 = \"{}\"", node_id('a')),
        format!("Nas = \"{}\"\nnas = \"{}\"", node_id('a'), node_id('b')),
    ] {
        let content = format!("version = 1\n[aliases]\n{entries}\n");
        std::fs::write(&file, &content).expect("write invalid fixture");
        let run = run_cli_against_home(
            |stream| {
                respond_node_list(stream, vec![summary('a', Some("other"))]);
                expect_no_more_requests(stream);
            },
            Some(home.path()),
            &["nodes"],
        );
        assert_eq!(run.status.code(), Some(5), "{}", run.stderr);
        assert!(run.stdout.is_empty());
        let set = run_cli_with_home(
            runtime.path(),
            Some(home.path()),
            &["node", "alias", &node_id('a'), "new"],
        );
        assert_eq!(set.status.code(), Some(5), "{}", set.stderr);
        assert_eq!(std::fs::read_to_string(&file).expect("read file"), content);
    }
}

#[test]
fn corrupt_alias_store_is_reported_and_never_overwritten() {
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let alias_path = home.join("aliases.toml");
    std::fs::create_dir_all(&home).expect("create home");
    std::fs::write(&alias_path, "version = 9\n").expect("write corrupt file");
    let queried = run_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &node_id('a')],
    );
    assert_eq!(queried.status.code(), Some(5), "{}", queried.stderr);
    assert!(queried.stderr.contains("invalid alias store"));
    let set = run_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &node_id('a'), "ai"],
    );
    assert_eq!(set.status.code(), Some(5), "{}", set.stderr);
    assert_eq!(
        std::fs::read_to_string(&alias_path).expect("read corrupt file"),
        "version = 9\n"
    );
}

#[test]
fn unresolved_reference_on_old_daemon_reports_unsupported() {
    let run = run_cli_against(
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
        &["node", "list", "gpu-01"],
    );
    assert_eq!(run.status.code(), Some(5), "{}", run.stderr);
    assert!(run.stdout.is_empty());
    assert_eq!(
        run.stderr,
        "nexcab: admin request failed: admin client decode error: invalid management protocol message\n"
    );
}

#[test]
fn node_alias_and_reference_usage_errors_exit_two() {
    let runtime = tempfile::tempdir().expect("tempdir");
    let home = tempfile::tempdir().expect("home temp dir");
    let id_a = node_id('a');
    let id_b = node_id('b');
    for args in [
        vec!["node", "alias"],
        vec!["node", "alias", ""],
        vec!["node", "alias", "--clear"],
        vec!["node", "alias", "--unknown"],
        vec!["node", "alias", "--edge", "nas"],
        vec!["node", "revoke", "--edge"],
        vec!["node", "alias", "ai", "nas", "extra"],
        vec!["node", "alias", "ai", "bad alias"],
        vec!["node", "alias", &id_a, "--edge"],
        vec!["node", "alias", &id_a, "edge-"],
        vec!["node", "alias", &id_a, "a..b"],
        vec!["node", "alias", &id_a, "nas_1"],
        vec!["node", "alias", &id_a, "127.0.0.1"],
        vec!["node", "alias", id_a.as_str(), id_b.as_str()],
        vec!["node", "alias", id_a.as_str(), "--unknown"],
        vec!["node", "alias", id_a.as_str(), "--clear", "--clear"],
        vec!["node", "alias", id_a.as_str(), "", "--clear"],
        vec!["node", "alias", id_a.as_str(), "--clear", "nas"],
        vec!["node", "alias", "remove", "bad/alias"],
        vec!["node", "revoke", "bad\tref"],
    ] {
        let run = run_cli_with_home(runtime.path(), Some(home.path()), &args);
        assert_eq!(run.status.code(), Some(2), "args {args:?}: {}", run.stderr);
        assert!(run.stdout.is_empty());
    }
    assert!(!home.path().join("aliases.lock").exists());
    assert!(!home.path().join("aliases.toml").exists());
}

/// Test-side holder of the CLI's cross-process alias lock file.
struct HeldAliasLock {
    file: std::fs::File,
}

impl HeldAliasLock {
    fn acquire(home: &Path) -> Self {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::AsRawFd;

        std::fs::create_dir_all(home).expect("create home");
        std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o700)).expect("chmod home");
        let path = home.join("aliases.lock");
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create(true);
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let file = options.open(&path).expect("open alias lock");
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        assert_eq!(result, 0, "acquire test alias lock");
        Self { file }
    }
}

impl Drop for HeldAliasLock {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;

        let result = unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
        assert_eq!(result, 0, "release test alias lock");
    }
}

/// Asserts that a CLI process stays blocked while the test holds the alias lock.
fn assert_cli_waits_for_alias_lock(child: &mut std::process::Child, context: &str) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(300);
    while std::time::Instant::now() < deadline {
        if let Some(status) = child.try_wait().expect("poll child") {
            panic!("{context}: CLI exited early with {status} while the alias lock was held");
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[test]
fn alias_set_blocks_on_lock_and_rechecks_conflict_against_latest_store() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let id_a = node_id('a');
    let id_b = node_id('b');
    let store_path = home.join("aliases.toml");

    let lock = HeldAliasLock::acquire(&home);
    let mut child = spawn_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &id_b, "prod"],
    );
    assert_cli_waits_for_alias_lock(&mut child, "alias set");
    // Another writer commits prod -> A while this CLI waits for the lock.
    std::fs::write(
        &store_path,
        format!("version = 1\n\n[aliases]\n\"prod\" = \"{id_a}\"\n"),
    )
    .expect("write competing store");
    drop(lock);

    let run = wait_cli(child);
    assert_eq!(run.status.code(), Some(5), "{}", run.stderr);
    assert!(run.stdout.is_empty());
    assert!(
        run.stderr.contains("is already assigned to node"),
        "{}",
        run.stderr
    );
    assert!(run.stderr.contains(&id_a), "{}", run.stderr);
    assert_alias(runtime.path(), &home, &id_a, "prod");
    assert_eq!(
        std::fs::read_to_string(&store_path).expect("read store"),
        format!("version = 1\n\n[aliases]\n\"prod\" = \"{id_a}\"\n")
    );
}

#[test]
fn alias_set_and_clear_apply_to_the_latest_store_after_waiting_for_lock() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let id_a = node_id('a');
    let id_b = node_id('b');
    let id_c = node_id('c');
    let id_d = node_id('d');
    let store_path = home.join("aliases.toml");

    // A stale snapshot must not resurrect an alias removed by another writer.
    {
        let lock = HeldAliasLock::acquire(&home);
        std::fs::write(
            &store_path,
            format!("version = 1\n\n[aliases]\n\"prod\" = \"{id_a}\"\n\"keep\" = \"{id_c}\"\n"),
        )
        .expect("write initial store");
        let mut child = spawn_cli_with_home(
            runtime.path(),
            Some(&home),
            &["node", "alias", &id_b, "new"],
        );
        assert_cli_waits_for_alias_lock(&mut child, "alias set");
        std::fs::write(
            &store_path,
            format!("version = 1\n\n[aliases]\n\"added\" = \"{id_d}\"\n\"keep\" = \"{id_c}\"\n"),
        )
        .expect("write concurrent store");
        drop(lock);
        let run = wait_cli(child);
        assert_eq!(run.status.code(), Some(0), "{}", run.stderr);
        assert_eq!(run.stdout, format!("alias: new node_id: {id_b}\n"));
        assert_eq!(
            std::fs::read_to_string(&store_path).expect("read store"),
            format!(
                "version = 1\n\n[aliases]\n\"added\" = \"{id_d}\"\n\"keep\" = \"{id_c}\"\n\"new\" = \"{id_b}\"\n"
            )
        );
        let contents = std::fs::read_to_string(&store_path).expect("read store");
        assert!(
            !contents.contains("\"prod\""),
            "removed alias resurrected: {contents}"
        );
    }

    // A removal must be decided against and applied to the latest store,
    // keeping entries added by another writer while this process waited.
    {
        let lock = HeldAliasLock::acquire(&home);
        let mut child = spawn_cli_with_home(
            runtime.path(),
            Some(&home),
            &["node", "alias", &id_c, "--clear"],
        );
        assert_cli_waits_for_alias_lock(&mut child, "alias clear");
        std::fs::write(
            &store_path,
            format!(
                "version = 1\n\n[aliases]\n\"added\" = \"{id_d}\"\n\"keep\" = \"{id_c}\"\n\"later\" = \"{id_a}\"\n\"new\" = \"{id_b}\"\n"
            ),
        )
        .expect("write concurrent store");
        drop(lock);
        let run = wait_cli(child);
        assert_eq!(run.status.code(), Some(0), "{}", run.stderr);
        assert_eq!(run.stdout, "alias removed: keep\n");
        assert_eq!(
            std::fs::read_to_string(&store_path).expect("read store"),
            format!(
                "version = 1\n\n[aliases]\n\"added\" = \"{id_d}\"\n\"later\" = \"{id_a}\"\n\"new\" = \"{id_b}\"\n"
            )
        );
    }
}

#[test]
fn concurrent_alias_set_of_the_same_alias_has_one_winner_and_consistent_store() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let id_a = node_id('a');
    let id_b = node_id('b');
    for round in 0..20 {
        let home_root = tempfile::tempdir().expect("home temp dir");
        let home = home_root.path().join("home");
        let first = spawn_cli_with_home(
            runtime.path(),
            Some(&home),
            &["node", "alias", &id_a, "prod"],
        );
        let second = spawn_cli_with_home(
            runtime.path(),
            Some(&home),
            &["node", "alias", &id_b, "prod"],
        );
        let first = wait_cli(first);
        let second = wait_cli(second);
        let (winner, winner_id, loser) = match (first.status.code(), second.status.code()) {
            (Some(0), Some(5)) => (first, id_a.clone(), second),
            (Some(5), Some(0)) => (second, id_b.clone(), first),
            (left, right) => panic!(
                "round {round}: expected one success and one conflict, got {left:?}/{right:?}: first={} second={}",
                first.stderr, second.stderr
            ),
        };
        assert_eq!(winner.stderr, "", "round {round}");
        assert_eq!(
            winner.stdout,
            format!("alias: prod node_id: {winner_id}\n"),
            "round {round}"
        );
        assert!(loser.stdout.is_empty(), "round {round}: {:?}", loser.stdout);
        assert!(
            loser.stderr.contains("is already assigned to node")
                && loser.stderr.contains(&winner_id),
            "round {round}: {:?}",
            loser.stderr
        );
        assert_alias(runtime.path(), &home, &winner_id, "prod");
        let contents = std::fs::read_to_string(home.join("aliases.toml")).expect("read store");
        assert_eq!(
            contents,
            format!("version = 1\n\n[aliases]\n\"prod\" = \"{winner_id}\"\n"),
            "round {round}"
        );
    }
}

#[test]
fn concurrent_alias_set_of_different_aliases_keeps_both_updates() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let id_a = node_id('a');
    let id_b = node_id('b');
    for round in 0..20 {
        let home_root = tempfile::tempdir().expect("home temp dir");
        let home = home_root.path().join("home");
        let first =
            spawn_cli_with_home(runtime.path(), Some(&home), &["node", "alias", &id_a, "ai"]);
        let second = spawn_cli_with_home(
            runtime.path(),
            Some(&home),
            &["node", "alias", &id_b, "nas"],
        );
        let first = wait_cli(first);
        let second = wait_cli(second);
        assert_eq!(
            first.status.code(),
            Some(0),
            "round {round}: {}",
            first.stderr
        );
        assert_eq!(
            second.status.code(),
            Some(0),
            "round {round}: {}",
            second.stderr
        );
        assert_alias(runtime.path(), &home, &id_a, "ai");
        assert_alias(runtime.path(), &home, &id_b, "nas");
        let contents = std::fs::read_to_string(home.join("aliases.toml")).expect("read store");
        assert_eq!(
            contents,
            format!("version = 1\n\n[aliases]\n\"ai\" = \"{id_a}\"\n\"nas\" = \"{id_b}\"\n"),
            "round {round}"
        );
    }
}

#[test]
fn concurrent_alias_clear_is_not_resurrected_by_concurrent_set() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let id_a = node_id('a');
    let id_b = node_id('b');
    let id_c = node_id('c');
    for round in 0..20 {
        let home_root = tempfile::tempdir().expect("home temp dir");
        let home = home_root.path().join("home");
        let setup_prod = run_cli_with_home(
            runtime.path(),
            Some(&home),
            &["node", "alias", &id_a, "prod"],
        );
        assert_eq!(setup_prod.status.code(), Some(0), "round {round}");
        let setup_keep = run_cli_with_home(
            runtime.path(),
            Some(&home),
            &["node", "alias", &id_c, "keep"],
        );
        assert_eq!(setup_keep.status.code(), Some(0), "round {round}");
        let remove = spawn_cli_with_home(
            runtime.path(),
            Some(&home),
            &["node", "alias", &id_a, "--clear"],
        );
        let add = spawn_cli_with_home(
            runtime.path(),
            Some(&home),
            &["node", "alias", &id_b, "new"],
        );
        let remove = wait_cli(remove);
        let add = wait_cli(add);
        assert_eq!(
            remove.status.code(),
            Some(0),
            "round {round}: {}",
            remove.stderr
        );
        assert_eq!(add.status.code(), Some(0), "round {round}: {}", add.stderr);
        assert_eq!(
            std::fs::read_to_string(home.join("aliases.toml")).expect("read store"),
            format!("version = 1\n\n[aliases]\n\"keep\" = \"{id_c}\"\n\"new\" = \"{id_b}\"\n"),
            "round {round}"
        );
        let contents = std::fs::read_to_string(home.join("aliases.toml")).expect("read store");
        assert!(
            !contents.contains("\"prod\""),
            "round {round}: removed alias resurrected: {contents}"
        );
    }
}

#[test]
fn ambiguous_revoke_is_refused_without_sending_unlink_request() {
    let run = run_cli_against(
        |stream| {
            respond_node_list(
                stream,
                vec![summary('a', Some("ai")), summary('b', Some("ai"))],
            );
            expect_no_more_requests(stream);
        },
        &["node", "revoke", "ai", "--direction", "outbound"],
    );
    assert_eq!(run.status.code(), Some(5), "{}", run.stderr);
    assert!(run.stdout.is_empty());
    assert_eq!(
        run.stderr,
        format!(
            "nexcab: ambiguous peer reference \"ai\": matches {}, {}\n",
            node_id('a'),
            node_id('b')
        )
    );

    // Alias equal to another node's short id is also ambiguous for revoke.
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let set = run_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &node_id('a'), "bbbbbbbb"],
    );
    assert_eq!(set.status.code(), Some(0), "{}", set.stderr);
    let run = run_cli_against_home(
        |stream| {
            respond_node_list(
                stream,
                vec![summary('a', Some("node-a")), summary('b', Some("node-b"))],
            );
            expect_no_more_requests(stream);
        },
        Some(&home),
        &["node", "revoke", "bbbbbbbb", "--direction", "outbound"],
    );
    assert_eq!(run.status.code(), Some(5), "{}", run.stderr);
    assert!(run.stdout.is_empty());
    assert_eq!(
        run.stderr,
        format!(
            "nexcab: ambiguous peer reference \"bbbbbbbb\": matches {}, {}\n",
            node_id('a'),
            node_id('b')
        )
    );
}

/// Controllable admin server: the test decides when each response is sent.
struct GatedServer {
    requests: std::sync::mpsc::Receiver<AdminRequest>,
    responses: std::sync::mpsc::Sender<AdminResponse>,
    handle: std::thread::JoinHandle<()>,
}

impl GatedServer {
    fn spawn(runtime_dir: &Path) -> Self {
        let endpoint = endpoint_path(runtime_dir);
        std::fs::create_dir_all(endpoint.parent().expect("parent")).expect("endpoint dir");
        let listener =
            std::os::unix::net::UnixListener::bind(&endpoint).expect("bind gated server");
        let (request_tx, requests) = std::sync::mpsc::channel::<AdminRequest>();
        let (responses, response_rx) = std::sync::mpsc::channel::<AdminResponse>();
        let handle = std::thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else {
                return;
            };
            while let Ok(Some(payload)) = read_frame(&mut stream) {
                let Ok(request) = decode_request(&payload) else {
                    return;
                };
                if request_tx.send(request).is_err() {
                    return;
                }
                let Ok(response) = response_rx.recv() else {
                    return;
                };
                let Ok(payload) = encode_response(&response) else {
                    return;
                };
                if write_frame(&mut stream, &payload).is_err() {
                    return;
                }
            }
        });
        Self {
            requests,
            responses,
            handle,
        }
    }

    fn request(&self, timeout: std::time::Duration) -> Option<AdminRequest> {
        self.requests.recv_timeout(timeout).ok()
    }

    fn respond(&self, response: AdminResponse) {
        self.responses.send(response).expect("send response");
    }

    fn finish(self) {
        drop(self.responses);
        self.handle.join().expect("join gated server");
    }
}

#[test]
fn alias_set_holds_lock_across_node_list_and_refuses_cross_snapshot_misselection() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let id_a = node_id('a');
    let id_b = node_id('b');
    let store_path = home.join("aliases.toml");

    // The writer holds the alias lock; node A has joined with the display
    // name "prod" and a concurrent writer committed prod -> B.
    let lock = HeldAliasLock::acquire(&home);
    std::fs::write(
        &store_path,
        format!("version = 1\n\n[aliases]\n\"prod\" = \"{id_b}\"\n"),
    )
    .expect("write competing alias");
    let server = GatedServer::spawn(runtime.path());
    let child = spawn_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", "prod", "new"],
    );

    // The CLI must not query the daemon while waiting for the alias lock, so
    // the node list and the alias mapping cannot come from two snapshots.
    assert!(
        server
            .request(std::time::Duration::from_millis(300))
            .is_none(),
        "alias set must acquire the alias lock before querying NodeList"
    );
    drop(lock);

    let first = server
        .request(std::time::Duration::from_millis(1000))
        .expect("NodeList request after lock release");
    assert_eq!(first.body, AdminRequestBody::NodeList);
    server.respond(AdminResponse {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminResponseBody::NodeList {
            nodes: vec![summary('a', Some("prod")), summary('b', None)],
        },
    });

    let run = wait_cli(child);
    assert_eq!(run.status.code(), Some(5), "{}", run.stderr);
    assert!(run.stdout.is_empty());
    assert_eq!(
        run.stderr,
        format!(
            "nexcab: ambiguous peer reference \"prod\": matches {}, {}\n",
            id_a, id_b
        )
    );
    let store = std::fs::read_to_string(&store_path).expect("read store");
    assert_eq!(
        store,
        format!("version = 1\n\n[aliases]\n\"prod\" = \"{id_b}\"\n"),
        "existing alias must be preserved and no new alias created"
    );
    assert!(!store.contains("\"new\""));
    server.finish();
}

#[test]
fn peer_lookup_commands_hold_lock_across_node_list_and_refuse_cross_snapshot_misselection() {
    let id_a = node_id('a');
    let id_b = node_id('b');
    for args in [
        vec!["node", "list", "prod"],
        vec!["node", "revoke", "prod", "--direction", "outbound"],
        vec!["node", "alias", "prod"],
        vec!["node", "alias", "prod", "--clear"],
    ] {
        let runtime = tempfile::tempdir().expect("runtime temp dir");
        let home_root = tempfile::tempdir().expect("home temp dir");
        let home = home_root.path().join("home");
        let store_path = home.join("aliases.toml");

        let lock = HeldAliasLock::acquire(&home);
        std::fs::write(
            &store_path,
            format!("version = 1\n\n[aliases]\n\"prod\" = \"{id_b}\"\n"),
        )
        .expect("write competing alias");
        let server = GatedServer::spawn(runtime.path());
        let child = spawn_cli_with_home(runtime.path(), Some(&home), &args);

        assert!(
            server
                .request(std::time::Duration::from_millis(300))
                .is_none(),
            "args {args:?}: must acquire the alias lock before querying NodeList"
        );
        drop(lock);

        let first = server
            .request(std::time::Duration::from_millis(1000))
            .expect("NodeList request after lock release");
        assert_eq!(first.body, AdminRequestBody::NodeList, "args {args:?}");
        server.respond(AdminResponse {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminResponseBody::NodeList {
                nodes: vec![summary('a', Some("prod")), summary('b', None)],
            },
        });

        let run = wait_cli(child);
        assert_eq!(run.status.code(), Some(5), "args {args:?}: {}", run.stderr);
        assert!(run.stdout.is_empty(), "args {args:?}");
        assert_eq!(
            run.stderr,
            format!(
                "nexcab: ambiguous peer reference \"prod\": matches {}, {}\n",
                id_a, id_b
            ),
            "args {args:?}"
        );
        assert!(
            server
                .request(std::time::Duration::from_millis(150))
                .is_none(),
            "args {args:?}: no follow-up management request may be sent"
        );
        assert_eq!(
            std::fs::read_to_string(&store_path).expect("read store"),
            format!("version = 1\n\n[aliases]\n\"prod\" = \"{id_b}\"\n"),
            "args {args:?}"
        );
        server.finish();
    }
}

#[test]
fn failed_node_list_query_releases_the_alias_lock() {
    let id_a = node_id('a');
    for args in [
        vec!["node", "alias", "prod", "new"],
        vec!["node", "list", "prod"],
        vec!["node", "revoke", "prod", "--direction", "outbound"],
        vec!["node", "alias", "prod"],
        vec!["node", "alias", "prod", "--clear"],
    ] {
        let runtime = tempfile::tempdir().expect("runtime temp dir");
        let home_root = tempfile::tempdir().expect("home temp dir");
        let home = home_root.path().join("home");
        let store_path = home.join("aliases.toml");

        let server = GatedServer::spawn(runtime.path());
        let first = spawn_cli_with_home(runtime.path(), Some(&home), &args);
        let request = server
            .request(std::time::Duration::from_millis(1000))
            .expect("NodeList request");
        assert_eq!(request.body, AdminRequestBody::NodeList, "args {args:?}");

        // While the first process waits for its NodeList response it holds the
        // alias lock; a second writer must block on that lock.
        let mut second =
            spawn_cli_with_home(runtime.path(), Some(&home), &["node", "alias", &id_a, "ai"]);
        assert_cli_waits_for_alias_lock(
            &mut second,
            &format!("full-id alias set while query holds lock ({args:?})"),
        );

        server.respond(AdminResponse::error(
            ADMIN_PROTOCOL_VERSION,
            AdminErrorCode::Internal,
            "RAW_QUERY_FAILURE",
        ));
        let first = wait_cli(first);
        assert_eq!(
            first.status.code(),
            Some(5),
            "args {args:?}: {}",
            first.stderr
        );
        assert!(first.stdout.is_empty(), "args {args:?}");
        assert_eq!(
            first.stderr, "nexcab: node diagnostics are unavailable (internal)\n",
            "args {args:?}"
        );
        assert!(!first.stderr.contains("RAW_QUERY_FAILURE"));

        // The failed query must release the lock so the waiting writer proceeds.
        let second = wait_cli(second);
        assert_eq!(
            second.status.code(),
            Some(0),
            "args {args:?}: {}",
            second.stderr
        );
        assert_eq!(
            second.stdout,
            format!("alias: ai node_id: {id_a}\n"),
            "args {args:?}"
        );
        assert_eq!(
            std::fs::read_to_string(&store_path).expect("read store"),
            format!("version = 1\n\n[aliases]\n\"ai\" = \"{id_a}\"\n"),
            "args {args:?}"
        );
        server.finish();
    }
}

/// Listener that records (without answering) any connection attempt.
struct RecordingListener {
    stop: Arc<AtomicBool>,
    connections: Arc<AtomicUsize>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl RecordingListener {
    fn spawn(runtime_dir: &Path) -> Self {
        let endpoint = endpoint_path(runtime_dir);
        std::fs::create_dir_all(endpoint.parent().expect("parent")).expect("endpoint dir");
        let listener = std::os::unix::net::UnixListener::bind(&endpoint).expect("bind recorder");
        listener
            .set_nonblocking(true)
            .expect("nonblocking recorder");
        let stop = Arc::new(AtomicBool::new(false));
        let connections = Arc::new(AtomicUsize::new(0));
        let stop_thread = Arc::clone(&stop);
        let connections_thread = Arc::clone(&connections);
        let handle = std::thread::spawn(move || {
            while !stop_thread.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        connections_thread.fetch_add(1, Ordering::SeqCst);
                        drop(stream);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            stop,
            connections,
            handle: Some(handle),
        }
    }

    fn connection_count(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }
}

impl Drop for RecordingListener {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            handle.join().expect("join recording listener");
        }
    }
}

#[test]
fn hanging_node_list_query_gives_lock_waiters_a_bounded_busy_exit() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let id_a = node_id('a');
    let store_path = home.join("aliases.toml");

    let server = GatedServer::spawn(runtime.path());
    let mut show = spawn_cli_with_home(runtime.path(), Some(&home), &["node", "list", "prod"]);
    let request = server
        .request(std::time::Duration::from_millis(1000))
        .expect("NodeList request from node list");
    assert_eq!(request.body, AdminRequestBody::NodeList);

    // The server withholds the NodeList response; `node list` holds the alias
    // lock while waiting for it. A pure local writer must fail boundedly.
    let started = std::time::Instant::now();
    let waiter = spawn_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &id_a, "dev"],
    );
    let waiter = wait_cli(waiter);
    let waiter_elapsed = started.elapsed();
    println!(
        "R4_BUSY waiter exit={:?} elapsed={:?} stderr={:?}",
        waiter.status.code(),
        waiter_elapsed,
        waiter.stderr
    );
    assert_eq!(waiter.status.code(), Some(6), "{}", waiter.stderr);
    assert!(waiter.stdout.is_empty());
    assert!(
        waiter.stderr.contains("alias lock is busy"),
        "{}",
        waiter.stderr
    );
    assert!(
        waiter.stderr.contains("retry the command"),
        "{}",
        waiter.stderr
    );
    assert!(
        waiter_elapsed >= std::time::Duration::from_millis(1000),
        "waiter must wait for the lock before timing out: {waiter_elapsed:?}"
    );
    assert!(
        waiter_elapsed < std::time::Duration::from_secs(5),
        "waiter must fail boundedly: {waiter_elapsed:?}"
    );
    assert!(
        !store_path.exists(),
        "timed-out writer must not write the store"
    );
    assert!(
        show.try_wait().expect("poll show").is_none(),
        "the lock holder is still waiting for its NodeList response"
    );

    // Closing the server without responding releases the holder; the lock is
    // then free and retrying the timed-out writer succeeds.
    server.finish();
    let show = wait_cli(show);
    assert_eq!(show.status.code(), Some(5), "{}", show.stderr);
    let retry = run_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &id_a, "dev"],
    );
    assert_eq!(retry.status.code(), Some(0), "{}", retry.stderr);
    assert_eq!(retry.stdout, format!("alias: dev node_id: {id_a}\n"));
    assert_eq!(
        std::fs::read_to_string(&store_path).expect("read retried store"),
        format!("version = 1\n\n[aliases]\n\"dev\" = \"{id_a}\"\n")
    );
}

#[test]
fn busy_waiters_make_no_daemon_requests_and_no_writes() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let id_a = node_id('a');
    let store_path = home.join("aliases.toml");

    let lock = HeldAliasLock::acquire(&home);
    let listener = RecordingListener::spawn(runtime.path());
    let started = std::time::Instant::now();
    let cases: &[&[&str]] = &[
        &["node", "list", "prod"],
        &["nodes", "prod"],
        &["node", "revoke", "prod", "--direction", "outbound"],
        &["node", "alias", "prod", "new"],
        &["node", "alias", "prod", "--clear"],
        &["node", "alias", "prod"],
        &["node", "alias", &id_a, "--clear"],
        &["node", "alias", &id_a, "dev"],
    ];
    let waiters: Vec<_> = cases
        .iter()
        .map(|args| (args, spawn_cli_with_home(runtime.path(), Some(&home), args)))
        .collect();
    for (args, child) in waiters {
        let run = wait_cli(child);
        assert_eq!(run.status.code(), Some(6), "args {args:?}: {}", run.stderr);
        assert!(run.stdout.is_empty(), "args {args:?}");
        assert!(
            run.stderr.contains("alias lock is busy") && run.stderr.contains("retry"),
            "args {args:?}: {}",
            run.stderr
        );
    }
    let elapsed = started.elapsed();
    println!(
        "R4_BUSY_ALL elapsed={elapsed:?} connections={}",
        listener.connection_count()
    );
    assert!(
        elapsed < std::time::Duration::from_secs(6),
        "all waiters must fail boundedly: {elapsed:?}"
    );
    assert_eq!(
        listener.connection_count(),
        0,
        "busy waiters must not connect to or query the daemon"
    );
    assert!(
        !store_path.exists(),
        "busy commands must not write the store"
    );

    drop(lock);
    let retry = run_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &id_a, "dev"],
    );
    assert_eq!(retry.status.code(), Some(0), "{}", retry.stderr);
    assert_eq!(
        std::fs::read_to_string(&store_path).expect("read retried store"),
        format!("version = 1\n\n[aliases]\n\"dev\" = \"{id_a}\"\n")
    );
    drop(listener);
}

#[test]
fn short_lock_contention_waits_then_succeeds() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let id_a = node_id('a');
    let store_path = home.join("aliases.toml");

    let lock = HeldAliasLock::acquire(&home);
    let mut waiter = spawn_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &id_a, "dev"],
    );
    std::thread::sleep(std::time::Duration::from_millis(100));
    assert!(
        waiter.try_wait().expect("poll waiter").is_none(),
        "short contention must wait instead of failing immediately"
    );
    drop(lock);
    let run = wait_cli(waiter);
    assert_eq!(run.status.code(), Some(0), "{}", run.stderr);
    assert_eq!(run.stdout, format!("alias: dev node_id: {id_a}\n"));
    assert_eq!(
        std::fs::read_to_string(&store_path).expect("read store"),
        format!("version = 1\n\n[aliases]\n\"dev\" = \"{id_a}\"\n")
    );
}

#[test]
fn alias_lock_system_errors_exit_five_not_busy() {
    use std::os::unix::fs::PermissionsExt;

    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let id_a = node_id('a');

    // A directory at the lock path is an invalid store, not lock contention.
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    std::fs::create_dir_all(&home).expect("create home");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).expect("chmod home");
    std::fs::create_dir(home.join("aliases.lock")).expect("create lock directory");
    let started = std::time::Instant::now();
    let invalid = run_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &id_a, "dev"],
    );
    println!(
        "R4_SYSTEM_ERROR invalid_lock exit={:?} elapsed={:?} stderr={:?}",
        invalid.status.code(),
        started.elapsed(),
        invalid.stderr
    );
    assert_eq!(invalid.status.code(), Some(5), "{}", invalid.stderr);
    assert!(invalid.stdout.is_empty());
    assert!(
        invalid.stderr.contains("alias lock must be a regular file"),
        "{}",
        invalid.stderr
    );
    assert!(!invalid.stderr.contains("busy"), "{}", invalid.stderr);
    assert!(!home.join("aliases.toml").exists());

    // An unwritable home without a lock file is an I/O error, not contention.
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    std::fs::create_dir_all(&home).expect("create home");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o500)).expect("restrict home");
    let started = std::time::Instant::now();
    let denied = run_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &id_a, "dev"],
    );
    let elapsed = started.elapsed();
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).expect("restore home");
    println!(
        "R4_SYSTEM_ERROR unwritable_home exit={:?} elapsed={:?} stderr={:?}",
        denied.status.code(),
        elapsed,
        denied.stderr
    );
    assert_eq!(denied.status.code(), Some(5), "{}", denied.stderr);
    assert!(denied.stdout.is_empty());
    assert!(
        denied.stderr.contains("alias store I/O error"),
        "{}",
        denied.stderr
    );
    assert!(!denied.stderr.contains("busy"), "{}", denied.stderr);
    assert!(
        elapsed < std::time::Duration::from_millis(800),
        "must not wait: {elapsed:?}"
    );
    assert!(!home.join("aliases.toml").exists());
}

#[test]
fn expired_lock_waiter_exits_busy_without_writing_and_retry_succeeds() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let id_a = node_id('a');
    let store_path = home.join("aliases.toml");

    let lock = HeldAliasLock::acquire(&home);
    let started = std::time::Instant::now();
    let mut waiter = spawn_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &id_a, "dev"],
    );
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(
        waiter.try_wait().expect("poll waiter").is_none(),
        "waiter must still be polling for the lock before SIGSTOP"
    );
    let stopped = unsafe { libc::kill(waiter.id() as i32, libc::SIGSTOP) };
    assert_eq!(stopped, 0, "SIGSTOP waiter");
    // Hold the lock past the waiter's 2 s bound while it is suspended.
    std::thread::sleep(std::time::Duration::from_millis(2300));
    drop(lock);
    let continued = unsafe { libc::kill(waiter.id() as i32, libc::SIGCONT) };
    assert_eq!(continued, 0, "SIGCONT waiter");
    let run = wait_cli(waiter);
    let elapsed = started.elapsed();
    println!(
        "R5_EXPIRED_WRITER exit={:?} elapsed={:?} stdout={:?} stderr={:?} store_exists={}",
        run.status.code(),
        elapsed,
        run.stdout,
        run.stderr,
        store_path.exists()
    );
    assert_eq!(run.status.code(), Some(6), "{}", run.stderr);
    assert!(run.stdout.is_empty());
    assert!(
        run.stderr.contains("alias lock is busy") && run.stderr.contains("retry the command"),
        "{}",
        run.stderr
    );
    assert!(
        !store_path.exists(),
        "an expired waiter must not write the alias store even when the lock is free on resume"
    );

    // The expired attempt released (or never took) the lock, so an immediate
    // retry succeeds.
    let retried_at = std::time::Instant::now();
    let retry = run_cli_with_home(
        runtime.path(),
        Some(&home),
        &["node", "alias", &id_a, "dev"],
    );
    println!(
        "R5_EXPIRED_WRITER_RETRY exit={:?} elapsed={:?}",
        retry.status.code(),
        retried_at.elapsed()
    );
    assert_eq!(retry.status.code(), Some(0), "{}", retry.stderr);
    assert_eq!(retry.stdout, format!("alias: dev node_id: {id_a}\n"));
    assert_eq!(
        std::fs::read_to_string(&store_path).expect("read retried store"),
        format!("version = 1\n\n[aliases]\n\"dev\" = \"{id_a}\"\n")
    );
}

#[test]
fn expired_non_full_reference_exits_busy_without_ipc_and_retry_succeeds() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let id_a = node_id('a');
    let store_path = home.join("aliases.toml");

    let lock = HeldAliasLock::acquire(&home);
    let listener = RecordingListener::spawn(runtime.path());
    let mut waiter = spawn_cli_with_home(runtime.path(), Some(&home), &["node", "list", "prod"]);
    std::thread::sleep(std::time::Duration::from_millis(200));
    assert!(
        waiter.try_wait().expect("poll waiter").is_none(),
        "waiter must still be polling for the lock before SIGSTOP"
    );
    let stopped = unsafe { libc::kill(waiter.id() as i32, libc::SIGSTOP) };
    assert_eq!(stopped, 0, "SIGSTOP waiter");
    std::thread::sleep(std::time::Duration::from_millis(2300));
    drop(lock);
    let continued = unsafe { libc::kill(waiter.id() as i32, libc::SIGCONT) };
    assert_eq!(continued, 0, "SIGCONT waiter");
    let run = wait_cli(waiter);
    println!(
        "R5_EXPIRED_SHOW exit={:?} stdout={:?} stderr={:?} connections={}",
        run.status.code(),
        run.stdout,
        run.stderr,
        listener.connection_count()
    );
    assert_eq!(run.status.code(), Some(6), "{}", run.stderr);
    assert!(run.stdout.is_empty());
    assert!(
        run.stderr.contains("alias lock is busy") && run.stderr.contains("retry the command"),
        "{}",
        run.stderr
    );
    assert_eq!(
        listener.connection_count(),
        0,
        "an expired non-full reference must not connect to or query the daemon"
    );
    assert!(!store_path.exists());
    drop(listener);

    // Re-running the reference resolution after the waiter expired succeeds
    // against a responsive daemon.
    let retry = run_cli_against_home(
        |stream| {
            respond_node_list(stream, vec![summary('a', Some("prod"))]);
            let request = read_request(stream);
            assert_eq!(
                request.body,
                AdminRequestBody::NodeShow { peer: node_id('a') }
            );
            respond(
                stream,
                &AdminResponse {
                    protocol: ADMIN_PROTOCOL_VERSION,
                    body: AdminResponseBody::NodeShow {
                        node: NodeDetailView {
                            node_id: node_id('a'),
                            name: Some("prod".to_owned()),
                            state: NodeConnectionState::Online,
                            offline_reason: None,
                        },
                    },
                },
            );
        },
        Some(&home),
        &["node", "list", "prod"],
    );
    assert_eq!(retry.status.code(), Some(0), "{}", retry.stderr);
    assert!(retry.stdout.contains(&format!("node_id: {id_a}")));
}
