//! CLI tests for simplified invitation and network membership commands:
//! `invite [--mode] [--ttl]`, `join` (alias `link`) and `remove` (alias
//! `unlink`), secret-free error output, and zero-change ambiguity refusal.

#![cfg(unix)]

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::thread;

use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminErrorCode, AdminRequest, AdminRequestBody, AdminResponse,
    AdminResponseBody, NodeConnectionState, NodeGrantView, NodeInviteResult, NodeOperationView,
    NodeRelationView, NodeSummaryView,
};
use nexcab_protocol::frame::{read_frame, write_frame};

struct CliRun {
    status: std::process::ExitStatus,
    stdout: String,
    stderr: String,
}

fn endpoint_path(runtime_dir: &Path) -> std::path::PathBuf {
    runtime_dir.join("nexcab").join("admin.sock")
}

fn run_cli(runtime_dir: &Path, home_dir: Option<&Path>, args: &[&str]) -> CliRun {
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
    let output = command.output().expect("run nexcab");
    CliRun {
        status: output.status,
        stdout: String::from_utf8(output.stdout).expect("utf8 stdout"),
        stderr: String::from_utf8(output.stderr).expect("utf8 stderr"),
    }
}

/// Runs one CLI invocation against a fake admin endpoint with an isolated
/// alias home so peer reference resolution never touches the real user home.
fn run_cli_against<F>(handler: F, args: &[&str]) -> CliRun
where
    F: FnOnce(&mut UnixStream) + Send,
{
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let endpoint = endpoint_path(runtime.path());
    std::fs::create_dir_all(endpoint.parent().expect("parent")).expect("endpoint dir");
    let listener = std::os::unix::net::UnixListener::bind(&endpoint).expect("bind fake server");
    thread::scope(|scope| {
        let handle = scope.spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            handler(&mut stream);
        });
        let run = run_cli(runtime.path(), Some(&home), args);
        handle.join().expect("fake server thread");
        run
    })
}

fn read_request(stream: &mut UnixStream) -> AdminRequest {
    let payload = read_frame(stream).expect("frame").expect("payload");
    nexcab_protocol::admin::decode_request(&payload).expect("decode request")
}

fn respond(stream: &mut UnixStream, response: &AdminResponse) {
    let payload = nexcab_protocol::admin::encode_response(response).expect("encode response");
    write_frame(stream, &payload).expect("write response");
}

fn node_id(c: char) -> String {
    c.to_string().repeat(64)
}

fn invite_result(mode: &str) -> AdminResponse {
    AdminResponse {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminResponseBody::Invite {
            invite: NodeInviteResult {
                token: "v1:issuer:nonce:mutual:1:sig".to_owned(),
                mode: mode.to_owned(),
                expires_at: 1234567890,
                issuer: node_id('a'),
            },
        },
    }
}

fn operation_result() -> AdminResponse {
    AdminResponse {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminResponseBody::Linked {
            operation: NodeOperationView {
                operation_id: "op-1".to_owned(),
                mode: "mutual".to_owned(),
                state: "committed".to_owned(),
                grants: vec![NodeGrantView {
                    caller: node_id('b'),
                    owner: node_id('a'),
                    grant_id: node_id('1'),
                    state: "committed".to_owned(),
                }],
            },
        },
    }
}

fn revoked_result() -> AdminResponse {
    AdminResponse {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminResponseBody::Unlinked {
            revoked: vec![NodeRelationView {
                peer: node_id('b'),
                direction: "outbound".to_owned(),
                state: "revoked".to_owned(),
                epoch: 4,
                grant_id: node_id('2'),
                operation_id: "op-1".to_owned(),
            }],
        },
    }
}

#[test]
fn invite_defaults_to_mutual_mode_and_600s_ttl() {
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(
                request.body,
                AdminRequestBody::Invite {
                    mode: "mutual".to_owned(),
                    ttl_secs: 600,
                }
            );
            respond(stream, &invite_result("mutual"));
        },
        &["invite"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert!(run.stderr.is_empty());
    assert!(run.stdout.contains("token: v1:issuer:nonce:mutual:1:sig"));
    assert!(run.stdout.contains("mode: mutual"));
    assert!(run.stdout.contains("expires_at: 1234567890"));
    assert!(run.stdout.contains(&format!("issuer: {}", node_id('a'))));
}

#[test]
fn invite_accepts_ttl_without_mode_and_keeps_outbound_mode() {
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(
                request.body,
                AdminRequestBody::Invite {
                    mode: "mutual".to_owned(),
                    ttl_secs: 120,
                }
            );
            respond(stream, &invite_result("mutual"));
        },
        &["invite", "--ttl", "120"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert!(run.stdout.contains("mode: mutual"));

    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(
                request.body,
                AdminRequestBody::Invite {
                    mode: "outbound".to_owned(),
                    ttl_secs: 3600,
                }
            );
            respond(stream, &invite_result("outbound"));
        },
        &["invite", "--mode", "outbound", "--ttl", "3600"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert!(run.stdout.contains("mode: outbound"));
}

#[test]
fn invite_rejects_out_of_range_ttl_before_connecting() {
    for ttl in ["0", "3601", "99999", "-1", "soon"] {
        let runtime = tempfile::tempdir().expect("runtime");
        let run = run_cli(runtime.path(), None, &["invite", "--ttl", ttl]);
        assert_eq!(
            run.status.code(),
            Some(2),
            "ttl {ttl}: stdout={} stderr={}",
            run.stdout,
            run.stderr
        );
        assert!(run.stdout.is_empty());
    }
}

#[test]
fn duplicate_single_value_options_exit_two_without_connecting_or_writing() {
    const TOKEN_A: &str = "v1:issuer:nonce:mutual:1:SECRETTOKENONE";
    const TOKEN_B: &str = "v1:issuer:nonce:mutual:1:SECRETTOKENTWO";
    const PIN_A: &str = "SHA256:SECRETPINONE";
    const PIN_B: &str = "SHA256:SECRETPINTWO";
    let peer_b = node_id('b');
    let cases: Vec<Vec<&str>> = vec![
        // Conflicting values: the later value must not silently win and
        // reverse a direction or widen an outbound invite to mutual.
        vec![
            "remove",
            "prod",
            "--direction",
            "inbound",
            "--direction",
            "outbound",
        ],
        vec![
            "unlink",
            "prod",
            "--direction",
            "outbound",
            "--direction",
            "inbound",
        ],
        vec![
            "remove",
            &peer_b,
            "--direction",
            "inbound",
            "--direction",
            "inbound",
        ],
        vec!["invite", "--mode", "outbound", "--mode", "mutual"],
        vec!["invite", "--mode", "mutual", "--mode", "mutual"],
        vec!["invite", "--ttl", "60", "--ttl", "120"],
        vec!["invite", "--ttl", "120", "--ttl", "120"],
        vec![
            "join",
            "127.0.0.1:5022",
            "--token",
            TOKEN_A,
            "--token",
            TOKEN_B,
            "--pin",
            PIN_A,
        ],
        vec![
            "join",
            "127.0.0.1:5022",
            "--token",
            TOKEN_A,
            "--token",
            TOKEN_A,
            "--pin",
            PIN_A,
        ],
        vec![
            "join",
            "127.0.0.1:5022",
            "--token",
            TOKEN_A,
            "--pin",
            PIN_A,
            "--pin",
            PIN_B,
        ],
        vec![
            "join",
            "127.0.0.1:5022",
            "--token",
            TOKEN_A,
            "--pin",
            PIN_A,
            "--pin",
            PIN_A,
        ],
        // Compatibility aliases apply the same single-value rule.
        vec![
            "link",
            "127.0.0.1:5022",
            "--token",
            TOKEN_A,
            "--token",
            TOKEN_B,
            "--pin",
            PIN_A,
        ],
        vec![
            "link",
            "127.0.0.1:5022",
            "--token",
            TOKEN_A,
            "--pin",
            PIN_A,
            "--pin",
            PIN_B,
        ],
    ];
    for args in cases {
        let runtime = tempfile::tempdir().expect("runtime");
        let home_root = tempfile::tempdir().expect("home temp dir");
        let home = home_root.path().join("home");
        let run = run_cli(runtime.path(), Some(&home), &args);
        // No daemon listens on this runtime dir: exit 3 would mean the CLI
        // tried to connect instead of rejecting the duplicated option.
        assert_eq!(
            run.status.code(),
            Some(2),
            "args {args:?}: stdout={} stderr={}",
            run.stdout,
            run.stderr
        );
        assert!(run.stdout.is_empty(), "args {args:?}: {}", run.stdout);
        assert!(
            !run.stderr.contains("SECRET"),
            "duplicate option error leaked an argument value for {args:?}: {}",
            run.stderr
        );
        assert!(
            !home.join("aliases.toml").exists(),
            "rejected invocation must not write the alias store: {args:?}"
        );
    }
}

#[test]
fn join_and_link_alias_send_the_same_link_request() {
    for verb in ["join", "link"] {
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
                respond(stream, &operation_result());
            },
            &[
                verb,
                "127.0.0.1:5022",
                "--token",
                "v1:token",
                "--pin",
                "SHA256:pin",
            ],
        );
        assert_eq!(run.status.code(), Some(0), "{verb} stderr: {}", run.stderr);
        assert!(run.stderr.is_empty());
        assert!(run.stdout.contains("operation_id: op-1"));
        assert!(run.stdout.contains("state: committed"));
        assert!(run.stdout.contains("grant: caller="));
    }
}

#[test]
fn remove_and_unlink_alias_send_the_same_unlink_request() {
    for verb in ["remove", "unlink"] {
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
                respond(stream, &revoked_result());
            },
            &[verb, &node_id('b'), "--direction", "outbound"],
        );
        assert_eq!(run.status.code(), Some(0), "{verb} stderr: {}", run.stderr);
        assert!(run.stderr.is_empty());
        assert!(run.stdout.contains("direction=outbound"));
        assert!(run.stdout.contains("state=revoked"));
        assert!(run.stdout.contains("epoch=4"));
    }
}

#[test]
fn join_usage_errors_never_echo_secret_argument_values() {
    const TOKEN: &str = "v1:issuer:nonce:mutual:1:SUPERSECRETTOKENVALUE";
    let runtime = tempfile::tempdir().expect("runtime");
    let cases: Vec<Vec<&str>> = vec![
        // `--token=value` form is an unknown option, never echoed.
        vec![
            "join",
            "127.0.0.1:5022",
            "--token=v1:issuer:nonce:mutual:1:SUPERSECRETTOKENVALUE",
            "--pin",
            "SHA256:pin",
        ],
        // A stray secret positional after the address is refused without echo.
        vec![
            "join",
            "127.0.0.1:5022",
            TOKEN,
            "--token",
            TOKEN,
            "--pin",
            "SHA256:pin",
        ],
        // Invalid pin/token shapes report fixed text, never the value.
        vec![
            "join",
            "127.0.0.1:5022",
            "--token",
            TOKEN,
            "--pin",
            "SUPERSECRETPIN",
        ],
        vec![
            "join",
            "127.0.0.1:5022",
            "--token",
            "",
            "--pin",
            "SHA256:pin",
        ],
        vec!["join", "--token", TOKEN, "--pin", "SHA256:pin"],
        vec![
            "join",
            "127.0.0.1:5022",
            "--token",
            TOKEN,
            "--pin",
            "SHA256:pin",
            "--tok",
        ],
    ];
    for args in cases {
        let run = run_cli(runtime.path(), None, &args);
        assert_eq!(run.status.code(), Some(2), "args {args:?}: {}", run.stderr);
        assert!(run.stdout.is_empty(), "args {args:?}");
        assert!(
            !run.stderr.contains("SUPERSECRET"),
            "usage error leaked secret for {args:?}: {}",
            run.stderr
        );
    }
}

#[test]
fn invite_and_remove_usage_errors_never_echo_argument_values() {
    let runtime = tempfile::tempdir().expect("runtime");
    let peer_b = node_id('b');
    for args in [
        vec!["invite", "--mode=SUPERSECRETMODE"],
        vec!["invite", "SUPERSECRETPOSITIONAL"],
        vec!["remove", "--direction=SUPERSECRETDIRECTION"],
        vec!["remove", &peer_b, "--extra", "SUPERSECRETVALUE"],
    ] {
        let run = run_cli(runtime.path(), None, &args);
        assert_eq!(run.status.code(), Some(2), "args {args:?}: {}", run.stderr);
        assert!(run.stdout.is_empty());
        assert!(
            !run.stderr.contains("SUPERSECRET"),
            "usage error leaked argument value for {args:?}: {}",
            run.stderr
        );
    }
}

#[test]
fn membership_errors_use_fixed_text_and_never_echo_server_secrets() {
    // A daemon message that carries the bearer token and raw storage text
    // must never reach stdout or stderr.
    const SECRET_MESSAGE: &str =
        "SQLITE_ERROR near SELECT token=v1:issuer:nonce:mutual:1:LEAKEDTOKENVALUE";
    let peer_b = node_id('b');
    let cases: Vec<(Vec<&str>, AdminErrorCode, &str, &str)> = vec![
        (
            vec!["invite"],
            AdminErrorCode::NodeConflict,
            "node enrollment conflict",
            "node_conflict",
        ),
        (
            vec![
                "join",
                "127.0.0.1:5022",
                "--token",
                "v1:token",
                "--pin",
                "SHA256:pin",
            ],
            AdminErrorCode::NodeExpired,
            "invitation or operation expired",
            "node_expired",
        ),
        (
            vec![
                "join",
                "127.0.0.1:5022",
                "--token",
                "v1:token",
                "--pin",
                "SHA256:pin",
            ],
            AdminErrorCode::NodeTokenInvalid,
            "invitation token is invalid",
            "node_token_invalid",
        ),
        (
            vec![
                "join",
                "127.0.0.1:5022",
                "--token",
                "v1:token",
                "--pin",
                "SHA256:pin",
            ],
            AdminErrorCode::NodeIdentityMismatch,
            "node identity mismatch",
            "node_identity_mismatch",
        ),
        (
            vec![
                "join",
                "127.0.0.1:5022",
                "--token",
                "v1:token",
                "--pin",
                "SHA256:pin",
            ],
            AdminErrorCode::NodeNetwork,
            "node network is unavailable",
            "node_network",
        ),
        (
            vec![
                "join",
                "127.0.0.1:5022",
                "--token",
                "v1:token",
                "--pin",
                "SHA256:pin",
            ],
            AdminErrorCode::InvalidNodeRequest,
            "invalid node request",
            "invalid_node_request",
        ),
        (
            vec![
                "join",
                "127.0.0.1:5022",
                "--token",
                "v1:token",
                "--pin",
                "SHA256:pin",
            ],
            AdminErrorCode::UnsupportedRequest,
            "node enrollment is not supported by the daemon",
            "unsupported_request",
        ),
        (
            vec![
                "join",
                "127.0.0.1:5022",
                "--token",
                "v1:token",
                "--pin",
                "SHA256:pin",
            ],
            AdminErrorCode::ResponseTooLarge,
            "node enrollment response exceeds management frame limit",
            "response_too_large",
        ),
        (
            vec![
                "join",
                "127.0.0.1:5022",
                "--token",
                "v1:token",
                "--pin",
                "SHA256:pin",
            ],
            AdminErrorCode::Internal,
            "node enrollment is unavailable",
            "internal",
        ),
        (
            vec!["remove", &peer_b],
            AdminErrorCode::NodeNotFound,
            "node not found",
            "node_not_found",
        ),
        (
            vec!["remove", &peer_b],
            AdminErrorCode::NodeConflict,
            "node enrollment conflict",
            "node_conflict",
        ),
    ];
    for (args, code, label, code_text) in cases {
        let run = run_cli_against(
            |stream| {
                let _request = read_request(stream);
                respond(
                    stream,
                    &AdminResponse::error(ADMIN_PROTOCOL_VERSION, code, SECRET_MESSAGE),
                );
            },
            &args,
        );
        assert_eq!(run.status.code(), Some(5), "args {args:?}: {}", run.stderr);
        assert!(run.stdout.is_empty(), "args {args:?}: {}", run.stdout);
        assert!(
            run.stderr.contains(label),
            "args {args:?}: expected {label:?} in stderr: {}",
            run.stderr
        );
        assert!(
            run.stderr.contains(code_text),
            "args {args:?}: expected code {code_text:?} in stderr: {}",
            run.stderr
        );
        assert!(
            !run.stderr.contains("LEAKEDTOKENVALUE") && !run.stderr.contains("SQLITE_ERROR"),
            "error output leaked server message for {args:?}: {}",
            run.stderr
        );
    }
}

fn summary(id: char, name: Option<&str>) -> NodeSummaryView {
    NodeSummaryView {
        node_id: node_id(id),
        name: name.map(str::to_owned),
        state: NodeConnectionState::Online,
        offline_reason: None,
    }
}

#[test]
fn remove_by_display_name_resolves_to_full_node_id() {
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(request.body, AdminRequestBody::NodeList);
            respond(
                stream,
                &AdminResponse {
                    protocol: ADMIN_PROTOCOL_VERSION,
                    body: AdminResponseBody::NodeList {
                        nodes: vec![summary('a', Some("gpu-01")), summary('b', Some("other"))],
                    },
                },
            );
            let request = read_request(stream);
            assert_eq!(
                request.body,
                AdminRequestBody::Unlink {
                    peer: node_id('a'),
                    direction: None,
                }
            );
            respond(
                stream,
                &AdminResponse {
                    protocol: ADMIN_PROTOCOL_VERSION,
                    body: AdminResponseBody::Unlinked {
                        revoked: vec![NodeRelationView {
                            peer: node_id('a'),
                            direction: "outbound".to_owned(),
                            state: "revoked".to_owned(),
                            epoch: 1,
                            grant_id: node_id('3'),
                            operation_id: "op-2".to_owned(),
                        }],
                    },
                },
            );
            assert!(
                read_frame(stream).expect("trailing request").is_none(),
                "remove must send exactly one unlink request"
            );
        },
        &["remove", "gpu-01"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert!(
        run.stdout
            .contains(&format!("relation: peer={}", node_id('a')))
    );
}

#[test]
fn ambiguous_remove_reference_makes_no_change() {
    let runtime = tempfile::tempdir().expect("runtime");
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    let endpoint = endpoint_path(runtime.path());
    std::fs::create_dir_all(endpoint.parent().expect("parent")).expect("endpoint dir");
    let listener = std::os::unix::net::UnixListener::bind(&endpoint).expect("bind fake server");
    let run = thread::scope(|scope| {
        let handle = scope.spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept");
            let request = read_request(&mut stream);
            assert_eq!(request.body, AdminRequestBody::NodeList);
            respond(
                &mut stream,
                &AdminResponse {
                    protocol: ADMIN_PROTOCOL_VERSION,
                    body: AdminResponseBody::NodeList {
                        nodes: vec![summary('a', Some("prod")), summary('c', Some("prod"))],
                    },
                },
            );
            // No mutation request may follow an ambiguous reference.
            assert!(
                read_frame(&mut stream).expect("trailing request").is_none(),
                "ambiguous remove must not send an unlink request"
            );
        });
        let run = run_cli(runtime.path(), Some(&home), &["remove", "prod"]);
        handle.join().expect("fake server thread");
        run
    });
    assert_eq!(run.status.code(), Some(5), "stderr: {}", run.stderr);
    assert!(run.stdout.is_empty());
    assert!(
        run.stderr.contains("ambiguous peer reference"),
        "{}",
        run.stderr
    );
    assert!(run.stderr.contains(&node_id('a')), "{}", run.stderr);
    assert!(run.stderr.contains(&node_id('c')), "{}", run.stderr);
    assert!(
        !home.join("aliases.toml").exists(),
        "failed reference resolution must not write the alias store"
    );
}

#[test]
fn help_lists_simplified_membership_commands() {
    let runtime = tempfile::tempdir().expect("runtime");
    let run = run_cli(runtime.path(), None, &["--help"]);
    assert_eq!(run.status.code(), Some(0));
    for needle in [
        "nexcab invite [--mode <mutual|outbound>] [--ttl <SECONDS>]",
        "nexcab join <ADDRESS> --token <TOKEN> --pin <SHA256_FINGERPRINT>",
        "nexcab remove <PEER> [--direction <outbound|inbound>]",
        "Compatibility aliases of `join` and `remove`",
    ] {
        assert!(run.stdout.contains(needle), "help missing {needle:?}");
    }
}
