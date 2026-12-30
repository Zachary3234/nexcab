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
fn node_list_and_nodes_print_the_daemon_names_and_aliases() {
    for args in [&["node", "list"][..], &["nodes"][..]] {
        let run = run_cli_against(
            |stream| {
                respond_node_list(
                    stream,
                    [
                        (
                            'b',
                            "node-b",
                            Some("Local-B.Home"),
                            NodeConnectionState::Online,
                            None,
                        ),
                        (
                            'c',
                            "node-cccccccc",
                            None,
                            NodeConnectionState::Offline,
                            Some(NodeOfflineReason::DialFailed),
                        ),
                        (
                            'd',
                            "node-dddddddd",
                            None,
                            NodeConnectionState::Unavailable,
                            None,
                        ),
                        (
                            'e',
                            "node-eeeeeeee",
                            None,
                            NodeConnectionState::Connecting,
                            None,
                        ),
                    ]
                    .into_iter()
                    .map(|(id, name, alias, state, offline_reason)| NodeSummaryView {
                        node_id: node_id(id),
                        name: name.to_owned(),
                        alias: alias.map(str::to_owned),
                        state,
                        offline_reason,
                    })
                    .collect(),
                );
                expect_no_more_requests(stream);
            },
            args,
        );
        assert_eq!(run.status.code(), Some(0), "args {args:?}: {}", run.stderr);
        assert!(run.stderr.is_empty());
        assert_eq!(
            run.stdout,
            format!(
                "node: {} name=node-b alias=Local-B.Home state=online offline_reason=-\n\
                 node: {} name=node-cccccccc alias=- state=offline offline_reason=dial_failed\n\
                 node: {} name=node-dddddddd alias=- state=unavailable offline_reason=-\n\
                 node: {} name=node-eeeeeeee alias=- state=connecting offline_reason=-\n",
                node_id('b'),
                node_id('c'),
                node_id('d'),
                node_id('e'),
            )
        );

        let empty = run_cli_against(
            |stream| {
                respond_node_list(stream, vec![]);
                expect_no_more_requests(stream);
            },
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
fn node_detail_sends_each_reference_directly_and_prints_the_alias_field() {
    let id = node_id('b');
    for (peer, alias) in [
        (id.as_str(), None),
        ("bbbb", Some("NAS.Home")),
        ("Main Office", Some("NAS.Home")),
        ("nas.HOME", Some("NAS.Home")),
    ] {
        for args in [&["node", "list", peer][..], &["nodes", peer][..]] {
            let run = run_cli_against(
                |stream| {
                    let request = read_request(stream);
                    assert_eq!(request.protocol, ADMIN_PROTOCOL_VERSION);
                    assert_eq!(
                        request.body,
                        AdminRequestBody::NodeShow {
                            peer: peer.to_owned()
                        }
                    );
                    respond(
                        stream,
                        &AdminResponse {
                            protocol: ADMIN_PROTOCOL_VERSION,
                            body: AdminResponseBody::NodeShow {
                                node: NodeDetailView {
                                    node_id: id.clone(),
                                    name: "Main Office".to_owned(),
                                    alias: alias.map(str::to_owned),
                                    state: NodeConnectionState::Offline,
                                    offline_reason: Some(NodeOfflineReason::SessionClosed),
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
                format!(
                    "node_id: {id}\nname: Main Office\nalias: {}\nstate: offline\noffline_reason: session_closed\n",
                    alias.unwrap_or("-"),
                ),
            );
            assert!(run.stderr.is_empty());
        }
    }
}

#[test]
fn node_alias_commands_use_the_daemon_and_ignore_a_malformed_legacy_file() {
    let home = tempfile::tempdir().expect("isolated home");
    let legacy_path = home.path().join("aliases.toml");
    let legacy_contents = b"malformed legacy alias records";
    std::fs::write(&legacy_path, legacy_contents).expect("seed obsolete alias file");
    let id = node_id('a');

    let cases: &[(&[&str], AdminRequestBody, Option<&str>, bool)] = &[
        (
            &["node", "alias", &id],
            AdminRequestBody::NodeAliasShow { peer: id.clone() },
            None,
            false,
        ),
        (
            &["node", "alias", &id, "NAS.Home"],
            AdminRequestBody::NodeAliasSet {
                peer: id.clone(),
                alias: "NAS.Home".to_owned(),
            },
            Some("NAS.Home"),
            false,
        ),
        (
            &["node", "alias", "nas.HOME"],
            AdminRequestBody::NodeAliasShow {
                peer: "nas.HOME".to_owned(),
            },
            Some("NAS.Home"),
            false,
        ),
        (
            &["node", "alias", "set", "Nas.Home"],
            AdminRequestBody::NodeAliasSet {
                peer: "set".to_owned(),
                alias: "Nas.Home".to_owned(),
            },
            Some("Nas.Home"),
            false,
        ),
        (
            &["node", "alias", "aaaa", "--clear"],
            AdminRequestBody::NodeAliasClear {
                peer: "aaaa".to_owned(),
            },
            Some("Nas.Home"),
            true,
        ),
        (
            &["node", "alias", "clear", ""],
            AdminRequestBody::NodeAliasClear {
                peer: "clear".to_owned(),
            },
            Some("Nas.Home"),
            true,
        ),
    ];
    for (args, expected_request, alias, cleared) in cases {
        let run = run_cli_against_home(
            |stream| {
                let request = read_request(stream);
                assert_eq!(request.protocol, ADMIN_PROTOCOL_VERSION);
                assert_eq!(&request.body, expected_request);
                respond(
                    stream,
                    &AdminResponse {
                        protocol: ADMIN_PROTOCOL_VERSION,
                        body: AdminResponseBody::NodeAlias {
                            node_id: id.clone(),
                            alias: alias.map(str::to_owned),
                        },
                    },
                );
                expect_no_more_requests(stream);
            },
            Some(home.path()),
            args,
        );
        assert_eq!(run.status.code(), Some(0), "args {args:?}: {}", run.stderr);
        assert!(run.stderr.is_empty());
        let expected_output = if *cleared {
            format!("alias removed: {}\n", alias.expect("removed alias"))
        } else {
            format!("alias: {} node_id: {id}\n", alias.unwrap_or("-"))
        };
        assert_eq!(run.stdout, expected_output, "args {args:?}");
        assert_eq!(
            std::fs::read(&legacy_path).expect("read legacy file"),
            legacy_contents
        );
        assert_eq!(
            std::fs::read_dir(home.path())
                .expect("read isolated home")
                .count(),
            1
        );
    }
}

#[test]
fn alias_and_diagnostic_errors_do_not_report_private_candidates_or_storage_details() {
    let id = node_id('a');
    let cases: &[(&[&str], AdminRequestBody, AdminErrorCode, &str)] = &[
        (
            &["node", "alias", &id, "nas.home"],
            AdminRequestBody::NodeAliasSet {
                peer: id.clone(),
                alias: "nas.home".to_owned(),
            },
            AdminErrorCode::AliasConflict,
            "alias already assigned to another node",
        ),
        (
            &["node", "alias", &id, "--clear"],
            AdminRequestBody::NodeAliasClear { peer: id.clone() },
            AdminErrorCode::AliasNotFound,
            "alias not found",
        ),
        (
            &["node", "alias", "prod", "nas"],
            AdminRequestBody::NodeAliasSet {
                peer: "prod".to_owned(),
                alias: "nas".to_owned(),
            },
            AdminErrorCode::AmbiguousNodeReference,
            "ambiguous node reference. Use the full node id",
        ),
        (
            &["nodes", "prod"],
            AdminRequestBody::NodeShow {
                peer: "prod".to_owned(),
            },
            AdminErrorCode::AmbiguousNodeReference,
            "ambiguous node reference. Use the full node id",
        ),
        (
            &["node", "alias", "ghost"],
            AdminRequestBody::NodeAliasShow {
                peer: "ghost".to_owned(),
            },
            AdminErrorCode::NodeNotFound,
            "node not found",
        ),
    ];
    for (args, expected_request, code, label) in cases {
        let run = run_cli_against(
            |stream| {
                assert_eq!(&read_request(stream).body, expected_request);
                respond(
                    stream,
                    &AdminResponse::error(
                        ADMIN_PROTOCOL_VERSION,
                        *code,
                        format!("PRIVATE_CANDIDATES {} {}", node_id('b'), node_id('c')),
                    ),
                );
                expect_no_more_requests(stream);
            },
            args,
        );
        assert_eq!(run.status.code(), Some(5), "args {args:?}: {}", run.stderr);
        assert!(run.stdout.is_empty());
        assert_eq!(
            run.stderr,
            format!("nexcab: {label} ({code})\n"),
            "args {args:?}"
        );
    }
}

#[test]
fn every_alias_action_requires_the_daemon_even_for_a_full_id() {
    let runtime = tempfile::tempdir().expect("isolated runtime");
    let home = tempfile::tempdir().expect("isolated home");
    let id = node_id('a');
    for args in [
        &["node", "alias", &id][..],
        &["node", "alias", &id, "nas.home"][..],
        &["node", "alias", &id, "--clear"][..],
    ] {
        let run = run_cli_with_home(runtime.path(), Some(home.path()), args);
        assert_eq!(run.status.code(), Some(3), "args {args:?}: {}", run.stderr);
        assert!(run.stdout.is_empty());
        assert_eq!(run.stderr, "nexcab: daemon is not running\n");
    }
    assert!(
        std::fs::read_dir(home.path())
            .expect("read isolated home")
            .next()
            .is_none()
    );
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
    assert!(
        std::fs::read_dir(home.path())
            .expect("read isolated home")
            .next()
            .is_none()
    );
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
        "unexpected trailing management request"
    );
}

#[test]
fn node_alias_and_reference_usage_errors_exit_two() {
    let runtime = tempfile::tempdir().expect("tempdir");
    let home = tempfile::tempdir().expect("home temp dir");
    let listener = RecordingListener::spawn(runtime.path());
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
    assert_eq!(listener.connection_count(), 0);
    assert!(
        std::fs::read_dir(home.path())
            .expect("read isolated home")
            .next()
            .is_none()
    );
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
