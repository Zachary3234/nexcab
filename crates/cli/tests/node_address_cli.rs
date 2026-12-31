//! CLI tests for `nexcab node address` (management protocol 1.0).

#![cfg(unix)]

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::thread;

use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminErrorCode, AdminRequest, AdminRequestBody, AdminResponse,
    AdminResponseBody, NodeAddressSource, NodeAddressView, decode_request, encode_response,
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

fn run_cli_with_home(runtime_dir: &Path, home_dir: Option<&Path>, args: &[&str]) -> CliRun {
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

fn address_view(source: NodeAddressSource, addresses: &[&str]) -> NodeAddressView {
    NodeAddressView {
        node_id: node_id('a'),
        source,
        addresses: addresses.iter().map(|value| (*value).to_owned()).collect(),
    }
}

#[test]
fn list_full_id_prints_address_view_in_order() {
    let id = node_id('a');
    let run = run_cli_against_home(
        |stream| {
            let request = read_request(stream);
            assert_eq!(request.protocol, ADMIN_PROTOCOL_VERSION);
            assert_eq!(
                request.body,
                AdminRequestBody::NodeAddressList { peer: id.clone() }
            );
            respond(
                stream,
                &AdminResponse {
                    protocol: ADMIN_PROTOCOL_VERSION,
                    body: AdminResponseBody::NodeAddressList {
                        node: address_view(
                            NodeAddressSource::Default,
                            &["127.0.0.1:5022", "[::1]:5023"],
                        ),
                    },
                },
            );
        },
        None,
        &["node", "address", &id],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert_eq!(
        run.stdout,
        format!("node: {id}\nsource: default\naddress: 127.0.0.1:5022\naddress: [::1]:5023\n")
    );
    assert!(run.stderr.is_empty());
}

#[test]
fn list_with_no_addresses_prints_only_identity_and_source() {
    let id = node_id('a');
    let run = run_cli_against_home(
        |stream| {
            let request = read_request(stream);
            assert_eq!(
                request.body,
                AdminRequestBody::NodeAddressList { peer: id.clone() }
            );
            respond(
                stream,
                &AdminResponse {
                    protocol: ADMIN_PROTOCOL_VERSION,
                    body: AdminResponseBody::NodeAddressList {
                        node: address_view(NodeAddressSource::Default, &[]),
                    },
                },
            );
        },
        None,
        &["node", "address", &id],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert_eq!(run.stdout, format!("node: {id}\nsource: default\n"));
}

#[test]
fn set_sends_every_address_and_prints_override_view() {
    let id = node_id('a');
    let run = run_cli_against_home(
        |stream| {
            let request = read_request(stream);
            assert_eq!(
                request.body,
                AdminRequestBody::NodeAddressSet {
                    peer: id.clone(),
                    addresses: vec!["127.0.0.1:5023".to_owned(), "[::1]:5024".to_owned()],
                }
            );
            respond(
                stream,
                &AdminResponse {
                    protocol: ADMIN_PROTOCOL_VERSION,
                    body: AdminResponseBody::NodeAddressSet {
                        node: address_view(
                            NodeAddressSource::Override,
                            &["127.0.0.1:5023", "[::1]:5024"],
                        ),
                    },
                },
            );
        },
        None,
        &["node", "address", &id, "127.0.0.1:5023", "[::1]:5024"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert_eq!(
        run.stdout,
        format!("node: {id}\nsource: override\naddress: 127.0.0.1:5023\naddress: [::1]:5024\n")
    );
}

#[test]
fn clear_sends_request_and_prints_restored_default_view() {
    let id = node_id('a');
    let run = run_cli_against_home(
        |stream| {
            let request = read_request(stream);
            assert_eq!(
                request.body,
                AdminRequestBody::NodeAddressClear { peer: id.clone() }
            );
            respond(
                stream,
                &AdminResponse {
                    protocol: ADMIN_PROTOCOL_VERSION,
                    body: AdminResponseBody::NodeAddressClear {
                        node: address_view(NodeAddressSource::Default, &["127.0.0.1:5022"]),
                    },
                },
            );
        },
        None,
        &["node", "address", &id, "--clear"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert_eq!(
        run.stdout,
        format!("node: {id}\nsource: default\naddress: 127.0.0.1:5022\n")
    );
}

#[test]
fn address_commands_send_non_full_references_directly() {
    let id = node_id('a');
    let default = address_view(NodeAddressSource::Default, &["127.0.0.1:5022"]);
    let override_view = address_view(NodeAddressSource::Override, &["127.0.0.1:5023"]);
    let cases: &[(&[&str], AdminRequestBody, AdminResponseBody, &str, &str)] = &[
        (
            &["node", "address", "list"],
            AdminRequestBody::NodeAddressList {
                peer: "list".to_owned(),
            },
            AdminResponseBody::NodeAddressList {
                node: default.clone(),
            },
            "default",
            "127.0.0.1:5022",
        ),
        (
            &["node", "address", "set", "127.0.0.1:5023"],
            AdminRequestBody::NodeAddressSet {
                peer: "set".to_owned(),
                addresses: vec!["127.0.0.1:5023".to_owned()],
            },
            AdminResponseBody::NodeAddressSet {
                node: override_view,
            },
            "override",
            "127.0.0.1:5023",
        ),
        (
            &["node", "address", "aaaa", "--clear"],
            AdminRequestBody::NodeAddressClear {
                peer: "aaaa".to_owned(),
            },
            AdminResponseBody::NodeAddressClear {
                node: default.clone(),
            },
            "default",
            "127.0.0.1:5022",
        ),
        (
            &["node", "address", "clear", ""],
            AdminRequestBody::NodeAddressClear {
                peer: "clear".to_owned(),
            },
            AdminResponseBody::NodeAddressClear { node: default },
            "default",
            "127.0.0.1:5022",
        ),
    ];
    for (args, expected_request, response, source, address) in cases {
        let run = run_cli_against_home(
            |stream| {
                let request = read_request(stream);
                assert_eq!(request.protocol, ADMIN_PROTOCOL_VERSION);
                assert_eq!(&request.body, expected_request);
                respond(
                    stream,
                    &AdminResponse {
                        protocol: ADMIN_PROTOCOL_VERSION,
                        body: response.clone(),
                    },
                );
                assert!(read_frame(stream).expect("read trailing request").is_none());
            },
            None,
            args,
        );
        assert_eq!(run.status.code(), Some(0), "args {args:?}: {}", run.stderr);
        assert_eq!(
            run.stdout,
            format!("node: {id}\nsource: {source}\naddress: {address}\n")
        );
        assert!(run.stderr.is_empty());
    }
}

#[test]
fn ambiguous_address_reference_returns_fixed_text_for_each_action() {
    let cases: &[(&[&str], AdminRequestBody)] = &[
        (
            &["node", "address", "prod"],
            AdminRequestBody::NodeAddressList {
                peer: "prod".to_owned(),
            },
        ),
        (
            &["node", "address", "prod", "127.0.0.1:5023"],
            AdminRequestBody::NodeAddressSet {
                peer: "prod".to_owned(),
                addresses: vec!["127.0.0.1:5023".to_owned()],
            },
        ),
        (
            &["node", "address", "prod", "--clear"],
            AdminRequestBody::NodeAddressClear {
                peer: "prod".to_owned(),
            },
        ),
        (
            &["node", "address", "prod", ""],
            AdminRequestBody::NodeAddressClear {
                peer: "prod".to_owned(),
            },
        ),
    ];
    for (args, expected_request) in cases {
        let run = run_cli_against_home(
            |stream| {
                assert_eq!(&read_request(stream).body, expected_request);
                respond(
                    stream,
                    &AdminResponse::error(
                        ADMIN_PROTOCOL_VERSION,
                        AdminErrorCode::AmbiguousNodeReference,
                        format!("PRIVATE_CANDIDATES {} {}", node_id('a'), node_id('b')),
                    ),
                );
                assert!(read_frame(stream).expect("read trailing request").is_none());
            },
            None,
            args,
        );
        assert_eq!(run.status.code(), Some(5), "args {args:?}: {}", run.stderr);
        assert!(run.stdout.is_empty());
        assert_eq!(
            run.stderr,
            "nexcab: ambiguous node reference. Use the full node id (ambiguous_node_reference)\n",
            "args {args:?}",
        );
    }
}

#[test]
fn usage_errors_exit_two_without_connecting() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let id = node_id('a');
    let home = tempfile::tempdir().expect("home temp dir");
    let cases: &[&[&str]] = &[
        &["node", "address"],
        &["node", "address", ""],
        &["node", "address", "--clear"],
        &["node", "address", "--unknown"],
        &["node", "address", "--edge", "--clear"],
        &["node", "address", &id, "--unknown"],
        &["node", "address", &id, "--clear", "--clear"],
        &["node", "address", &id, "", ""],
        &["node", "address", &id, "", "--clear"],
        &["node", "address", &id, "--clear", ""],
        &["node", "address", &id, "--clear", "127.0.0.1:5023"],
        &["node", "address", &id, "127.0.0.1:5023", "--clear"],
        &["node", "address", &id, "127.0.0.1:5023", ""],
        &["node", "address", &id, "127.0.0.1:5023\n"],
    ];
    for args in cases {
        let run = run_cli_with_home(runtime.path(), Some(home.path()), args);
        assert_eq!(
            run.status.code(),
            Some(2),
            "args {args:?} stdout={} stderr={}",
            run.stdout,
            run.stderr
        );
        assert!(run.stdout.is_empty(), "args {args:?}");
        assert_eq!(run.stderr.lines().count(), 2, "args {args:?}");
        assert!(run.stderr.starts_with("nexcab: "), "args {args:?}");
        assert!(
            run.stderr
                .ends_with("Run 'nexcab node --help' for usage.\n"),
            "args {args:?}"
        );
    }
    assert!(
        std::fs::read_dir(home.path())
            .expect("read isolated home")
            .next()
            .is_none()
    );
}

#[test]
fn full_id_without_daemon_exits_three() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let id = node_id('a');
    let run = run_cli_with_home(runtime.path(), None, &["node", "address", &id]);
    assert_eq!(run.status.code(), Some(3), "stderr: {}", run.stderr);
    assert_eq!(run.stderr, "nexcab: daemon is not running\n");
}

#[test]
fn server_errors_use_fixed_safe_messages_without_echoing_server_text() {
    const RAW_MARKER: &str = "RAW_STORAGE_DIAGNOSTIC_MARKER";
    let id = node_id('a');
    let cases = [
        (
            AdminErrorCode::NodeNotFound,
            "no active relation for peer",
            "node not found (node_not_found)",
        ),
        (
            AdminErrorCode::InvalidNodeRequest,
            RAW_MARKER,
            "invalid node request (invalid_node_request)",
        ),
        (
            AdminErrorCode::UnsupportedRequest,
            RAW_MARKER,
            "node address maintenance is not supported by the daemon (unsupported_request)",
        ),
        (
            AdminErrorCode::ResponseTooLarge,
            RAW_MARKER,
            "node address response exceeds management frame limit (response_too_large)",
        ),
        (
            AdminErrorCode::Internal,
            RAW_MARKER,
            "node address maintenance is unavailable (internal)",
        ),
    ];
    for (code, server_message, expected) in cases {
        let args = ["node", "address", &id];
        let run = run_cli_against_home(
            |stream| {
                let _request = read_request(stream);
                respond(
                    stream,
                    &AdminResponse::error(ADMIN_PROTOCOL_VERSION, code, server_message),
                );
            },
            None,
            &args,
        );
        assert_eq!(run.status.code(), Some(5), "code {code:?}: {}", run.stderr);
        assert_eq!(run.stderr, format!("nexcab: {expected}\n"), "code {code:?}");
        assert!(!run.stderr.contains(RAW_MARKER), "code {code:?}");
        assert!(run.stdout.is_empty(), "code {code:?}");
    }
}

#[test]
fn address_commands_accept_negotiated_baseline_response() {
    let id = node_id('a');
    let run = run_cli_against_home(
        |stream| {
            let request = read_request(stream);
            assert_eq!(request.protocol, ADMIN_PROTOCOL_VERSION);
            assert_eq!(request.body.minimum_minor(), 0);
            respond(
                stream,
                &AdminResponse {
                    protocol: nexcab_protocol::admin::AdminProtocolVersion::new(1, 0),
                    body: AdminResponseBody::NodeAddressClear {
                        node: address_view(NodeAddressSource::Default, &[]),
                    },
                },
            );
        },
        None,
        &["node", "address", &id, "--clear"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
}
