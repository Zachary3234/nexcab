//! CLI tests for invitations, joining and revoking peer access, safe error output,
//! and rejection of ambiguous references without changes.

#![cfg(unix)]

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::Command;
use std::thread;

use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminErrorCode, AdminProtocolVersion, AdminRequest, AdminRequestBody,
    AdminResponse, AdminResponseBody, NodeGrantView, NodeInviteResult, NodeOperationView,
    NodeRelationView,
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

/// Runs one CLI invocation against an isolated fake admin endpoint.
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
        &["node", "invite"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert!(run.stderr.is_empty());
    assert!(run.stdout.contains("token: v1:issuer:nonce:mutual:1:sig"));
    assert!(run.stdout.contains("mode: mutual"));
    assert!(!run.stdout.contains("allowed_source_cidrs"));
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
        &["node", "invite", "--ttl", "120"],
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
        &["node", "invite", "--mode", "outbound", "--ttl", "3600"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert!(run.stdout.contains("mode: outbound"));
}

#[test]
fn restricted_invite_sends_a_distinct_request_and_prints_canonical_networks() {
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            let expected = vec!["192.0.2.0/24".to_owned(), "2001:db8::/32".to_owned()];
            assert_eq!(request.protocol, AdminProtocolVersion::new(1, 1));
            assert_eq!(
                request.body,
                AdminRequestBody::InviteRestricted {
                    mode: "mutual".to_owned(),
                    ttl_secs: 600,
                    allowed_source_cidrs: expected.clone(),
                }
            );
            let AdminResponseBody::Invite { mut invite } = invite_result("mutual").body else {
                unreachable!()
            };
            invite.token = "v2:issuer:nonce:mutual:1:192.0.2.0/24,2001:db8::/32:sig".to_owned();
            respond(
                stream,
                &AdminResponse {
                    protocol: ADMIN_PROTOCOL_VERSION,
                    body: AdminResponseBody::InviteRestricted {
                        invite,
                        allowed_source_cidrs: expected,
                    },
                },
            );
        },
        &[
            "node",
            "invite",
            "--allow-cidr",
            "192.0.2.0/24",
            "--allow-cidr",
            "::FFFF:C000:0200/120",
            "--allow-cidr",
            "2001:DB8::/32",
        ],
    );
    assert!(run.status.success(), "stderr: {}", run.stderr);
    assert!(run.stdout.contains("token: v2:"));
    assert!(
        run.stdout
            .contains("allowed_source_cidrs: 192.0.2.0/24, 2001:db8::/32")
    );
}

#[test]
fn restricted_invite_rejects_a_1_0_daemon_without_resending() {
    let version = AdminProtocolVersion::new(1, 0);
    let run = run_cli_against(
        |stream| {
            assert!(matches!(
                read_request(stream).body,
                AdminRequestBody::InviteRestricted { .. }
            ));
            respond(
                stream,
                &AdminResponse::error(
                    version,
                    AdminErrorCode::UnsupportedRequest,
                    "unknown request",
                ),
            );
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(5)))
                .unwrap();
            assert!(
                read_frame(stream)
                    .expect("read through client close")
                    .is_none()
            );
        },
        &["node", "invite", "--allow-cidr", "192.0.2.0/24"],
    );
    assert_eq!(run.status.code(), Some(4));
    assert!(run.stdout.is_empty());
    assert!(
        run.stderr
            .contains("incompatible management protocol version")
    );
}

#[test]
fn restricted_invite_rejects_invalid_cidr_arguments_before_connecting() {
    let runtime = tempfile::tempdir().unwrap();
    for value in [
        "192.0.2.1/24",
        "192.0.2.0/33",
        "2001:db8::/129",
        "PRIVATE_MISTYPED_VALUE",
    ] {
        let run = run_cli(
            runtime.path(),
            None,
            &["node", "invite", "--allow-cidr", value],
        );
        assert_eq!(run.status.code(), Some(2), "stderr: {}", run.stderr);
        assert!(run.stdout.is_empty());
        assert!(!run.stderr.contains(value));
    }
    for (value, count) in [
        ("::/0", 33),
        ("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff/128", 12),
    ] {
        let mut args = vec!["node", "invite"];
        for _ in 0..count {
            args.extend(["--allow-cidr", value]);
        }
        let run = run_cli(runtime.path(), None, &args);
        assert_eq!(run.status.code(), Some(2), "stderr: {}", run.stderr);
    }
}

#[test]
fn invite_rejects_out_of_range_ttl_before_connecting() {
    for ttl in ["0", "3601", "99999", "-1", "soon"] {
        let runtime = tempfile::tempdir().expect("runtime");
        let run = run_cli(runtime.path(), None, &["node", "invite", "--ttl", ttl]);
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
            "node",
            "revoke",
            "prod",
            "--direction",
            "inbound",
            "--direction",
            "outbound",
        ],
        vec![
            "node",
            "revoke",
            "prod",
            "--direction",
            "outbound",
            "--direction",
            "inbound",
        ],
        vec![
            "node",
            "revoke",
            &peer_b,
            "--direction",
            "inbound",
            "--direction",
            "inbound",
        ],
        vec!["node", "invite", "--mode", "outbound", "--mode", "mutual"],
        vec!["node", "invite", "--mode", "mutual", "--mode", "mutual"],
        vec!["node", "invite", "--ttl", "60", "--ttl", "120"],
        vec!["node", "invite", "--ttl", "120", "--ttl", "120"],
        vec![
            "node",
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
            "node",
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
            "node",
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
            "node",
            "join",
            "127.0.0.1:5022",
            "--token",
            TOKEN_A,
            "--pin",
            PIN_A,
            "--pin",
            PIN_A,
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
            !home.exists(),
            "rejected invocation must not create a home: {args:?}"
        );
    }
}

#[test]
fn join_sends_the_link_request() {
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
    assert!(run.stderr.is_empty());
    assert!(run.stdout.contains("operation_id: op-1"));
    assert!(run.stdout.contains("state: committed"));
    assert!(run.stdout.contains("grant: caller="));
}

#[test]
fn revoke_sends_the_unlink_request() {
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
        &["node", "revoke", &node_id('b'), "--direction", "outbound"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert!(run.stderr.is_empty());
    assert!(run.stdout.contains("direction=outbound"));
    assert!(run.stdout.contains("state=revoked"));
    assert!(run.stdout.contains("epoch=4"));
}

#[test]
fn join_usage_errors_never_echo_secret_argument_values() {
    const TOKEN: &str = "v1:issuer:nonce:mutual:1:SUPERSECRETTOKENVALUE";
    let runtime = tempfile::tempdir().expect("runtime");
    let cases: Vec<Vec<&str>> = vec![
        // `--token=value` form is an unknown option, never echoed.
        vec![
            "node",
            "join",
            "127.0.0.1:5022",
            "--token=v1:issuer:nonce:mutual:1:SUPERSECRETTOKENVALUE",
            "--pin",
            "SHA256:pin",
        ],
        // A stray secret positional after the address is refused without echo.
        vec![
            "node",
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
            "node",
            "join",
            "127.0.0.1:5022",
            "--token",
            TOKEN,
            "--pin",
            "SUPERSECRETPIN",
        ],
        vec![
            "node",
            "join",
            "127.0.0.1:5022",
            "--token",
            "",
            "--pin",
            "SHA256:pin",
        ],
        vec!["node", "join", "--token", TOKEN, "--pin", "SHA256:pin"],
        vec![
            "node",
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
fn invite_and_revoke_usage_errors_never_echo_argument_values() {
    let runtime = tempfile::tempdir().expect("runtime");
    let peer_b = node_id('b');
    for args in [
        vec!["node", "invite", "--mode=SUPERSECRETMODE"],
        vec!["node", "invite", "SUPERSECRETPOSITIONAL"],
        vec!["node", "revoke", "--direction=SUPERSECRETDIRECTION"],
        vec!["node", "revoke", &peer_b, "--extra", "SUPERSECRETVALUE"],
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
            vec!["node", "invite"],
            AdminErrorCode::NodeConflict,
            "node enrollment conflict",
            "node_conflict",
        ),
        (
            vec![
                "node",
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
                "node",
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
                "node",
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
                "node",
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
                "node",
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
                "node",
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
                "node",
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
                "node",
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
            vec!["node", "revoke", &peer_b],
            AdminErrorCode::NodeNotFound,
            "node not found",
            "node_not_found",
        ),
        (
            vec!["node", "revoke", &peer_b],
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

#[test]
fn revoke_sends_non_full_references_without_a_prior_query() {
    for reference in ["Main Office", "aaaa", "NAS.Home"] {
        let run = run_cli_against(
            |stream| {
                let request = read_request(stream);
                assert_eq!(request.protocol, ADMIN_PROTOCOL_VERSION);
                assert_eq!(
                    request.body,
                    AdminRequestBody::Unlink {
                        peer: reference.to_owned(),
                        direction: None
                    },
                );
                respond(stream, &revoked_result());
                assert!(read_frame(stream).expect("trailing request").is_none());
            },
            &["node", "revoke", reference],
        );
        assert_eq!(
            run.status.code(),
            Some(0),
            "ref {reference}: {}",
            run.stderr
        );
        assert!(
            run.stdout
                .contains(&format!("relation: peer={}", node_id('b')))
        );
        assert!(run.stderr.is_empty());
    }
}

#[test]
fn ambiguous_revoke_reference_reports_no_private_candidates() {
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(
                request.body,
                AdminRequestBody::Unlink {
                    peer: "prod".to_owned(),
                    direction: None
                },
            );
            respond(
                stream,
                &AdminResponse::error(
                    ADMIN_PROTOCOL_VERSION,
                    AdminErrorCode::AmbiguousNodeReference,
                    format!("PRIVATE_CANDIDATES {} {}", node_id('a'), node_id('c')),
                ),
            );
            assert!(read_frame(stream).expect("trailing request").is_none());
        },
        &["node", "revoke", "prod"],
    );
    assert_eq!(run.status.code(), Some(5), "stderr: {}", run.stderr);
    assert!(run.stdout.is_empty());
    assert_eq!(
        run.stderr,
        "nexcab: ambiguous node reference. Use the full node id (ambiguous_node_reference)\n",
    );
}

#[test]
fn help_lists_membership_commands() {
    let runtime = tempfile::tempdir().expect("runtime");
    let run = run_cli(runtime.path(), None, &["node", "--help"]);
    assert_eq!(run.status.code(), Some(0));
    for needle in [
        "nexcab node invite [--mode <mutual|outbound>] [--ttl <SECONDS>]",
        "nexcab node join <ADDRESS> --token <TOKEN> --pin <SHA256_FINGERPRINT>",
        "nexcab node revoke <PEER> [--direction <outbound|inbound>]",
        "Aliases use ASCII hostname syntax",
        "if the display name starts with --",
    ] {
        assert!(run.stdout.contains(needle), "help missing {needle:?}");
    }
    for usage in [
        "nexcab invite",
        "nexcab join",
        "nexcab remove",
        "nexcab node remove",
    ] {
        assert!(!run.stdout.contains(usage), "unexpected usage {usage}");
    }
    for word in run.stdout.split(|ch: char| !ch.is_ascii_alphabetic()) {
        assert!(
            !matches!(word, "link" | "unlink"),
            "unexpected command {word}"
        );
    }
}

#[test]
fn unknown_membership_commands_fail_before_connecting_or_resolving_peers() {
    let runtime = tempfile::tempdir().expect("runtime");
    let root = tempfile::tempdir().expect("home root");
    let home = root.path().join("home");
    for args in [
        &["invite"][..],
        &[
            "join",
            "127.0.0.1:5022",
            "--token",
            "SECRET",
            "--pin",
            "SHA256:SECRET",
        ][..],
        &["remove", "SECRET"][..],
        &[
            "link",
            "127.0.0.1:5022",
            "--token",
            "SECRET",
            "--pin",
            "SHA256:SECRET",
        ][..],
        &["unlink", "SECRET", "--direction", "outbound"][..],
    ] {
        let run = run_cli(runtime.path(), Some(&home), args);
        assert_eq!(run.status.code(), Some(2), "{args:?}: {}", run.stderr);
        assert!(run.stdout.is_empty());
        assert!(
            run.stderr
                .starts_with(&format!("nexcab: unknown command or option: {}\n", args[0]))
        );
        assert!(!run.stderr.contains("SECRET"));
        assert!(!home.exists(), "must not create a home");
    }
    for command in ["remove", "link", "unlink"] {
        let run = run_cli(runtime.path(), Some(&home), &["node", command, "SECRET"]);
        assert_eq!(run.status.code(), Some(2));
        assert!(run.stderr.contains("unknown node subcommand"));
        assert!(run.stdout.is_empty());
        assert!(!run.stderr.contains("SECRET"));
        assert!(!home.exists());
    }
}
