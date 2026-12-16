//! CLI tests for node invite/link/unlink commands (CAB-009).

#![cfg(unix)]

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::thread;

use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminRequest, AdminRequestBody, AdminResponse, AdminResponseBody,
    NodeGrantView, NodeInviteResult, NodeOperationView, NodeRelationView, decode_request,
    encode_response,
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
