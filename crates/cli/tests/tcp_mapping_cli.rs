#![cfg(unix)]

//! CLI tests for remote TCP mapping management: the `service list` mapping
//! lines, `service list <NODE:ENTRY>` and `service tcp <NODE:ENTRY>
//! <PORT|auto>`. The harness spawns the real `nexcab` binary against a fake
//! Unix-socket management server so request encoding, peer resolution, output
//! formatting and exit codes are observed end to end.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::thread;

use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminErrorCode, AdminProtocolVersion, AdminRequest, AdminRequestBody,
    AdminResponse, AdminResponseBody, MappingMode, MappingState, NodeConnectionState,
    NodeSummaryView, ServiceEndpointType, ServiceEntryView, ServiceGroupView, ServiceVisibility,
    TcpMappingView, decode_request, encode_response,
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

fn expect_no_more_requests(stream: &mut UnixStream) {
    assert!(
        read_frame(stream).expect("read trailing request").is_none(),
        "unexpected request after the mapping response"
    );
}

fn node_id(c: char) -> String {
    c.to_string().repeat(64)
}

fn mapping(
    source: &str,
    entry: &str,
    port: Option<u16>,
    mode: MappingMode,
    state: MappingState,
    last_error: Option<&str>,
) -> TcpMappingView {
    TcpMappingView {
        source_node_id: source.to_owned(),
        entry_id: entry.to_owned(),
        assigned_port: port,
        mode,
        state,
        last_error: last_error.map(str::to_owned),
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

fn web_group() -> ServiceGroupView {
    ServiceGroupView {
        group_id: "web".to_owned(),
        name: "Web".to_owned(),
        visibility: ServiceVisibility::Shared,
        enabled: true,
        health_check: None,
        entries: vec![ServiceEntryView {
            entry_id: "api".to_owned(),
            name: "Web API".to_owned(),
            endpoint_type: ServiceEndpointType::HttpPath,
            endpoint: Some("/web/".to_owned()),
            upstream: "http://127.0.0.1:8080/v1/".to_owned(),
            visibility: ServiceVisibility::Shared,
            auth: false,
            health_check: None,
        }],
    }
}

fn service_list_response(
    protocol: AdminProtocolVersion,
    groups: Vec<ServiceGroupView>,
) -> AdminResponse {
    AdminResponse {
        protocol,
        body: AdminResponseBody::ServiceList {
            snapshot_version: 1,
            groups,
        },
    }
}

fn mapping_list_response(mappings: Vec<TcpMappingView>) -> AdminResponse {
    AdminResponse {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminResponseBody::TcpMappingList { mappings },
    }
}

fn mapping_show_response(mapping: TcpMappingView) -> AdminResponse {
    AdminResponse {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminResponseBody::TcpMappingShow { mapping },
    }
}

fn set_port_response(mapping: TcpMappingView) -> AdminResponse {
    AdminResponse {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminResponseBody::TcpMappingSetPort { mapping },
    }
}

fn set_auto_response(mapping: TcpMappingView) -> AdminResponse {
    AdminResponse {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminResponseBody::TcpMappingSetAuto { mapping },
    }
}

fn node_list_response(nodes: Vec<NodeSummaryView>) -> AdminResponse {
    AdminResponse {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminResponseBody::NodeList { nodes },
    }
}

/// The local group block printed by `service list` before any mapping lines.
const WEB_GROUP_BLOCK: &str = "snapshot_version: 1\n\
group: web (Web) visibility=shared enabled=true\n  \
entry: api (Web API) endpoint_type=http_path endpoint=/web/ upstream=http://127.0.0.1:8080/v1/ visibility=shared auth=false\n";

// ---------------------------------------------------------------------------
// Usage errors: every syntax check happens before connecting, so a malformed
// argument exits 2 without a daemon connection or an alias-file access.
// ---------------------------------------------------------------------------

#[test]
fn service_mapping_usage_errors_exit_two_without_connecting() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home = tempfile::tempdir().expect("home temp dir");
    let cases = [
        // `service tcp` requires both arguments.
        (
            &["service", "tcp"][..],
            "service tcp requires <NODE:ENTRY> <PORT|auto>",
        ),
        (
            &["service", "tcp", "node:entry"][..],
            "service tcp requires a port or auto",
        ),
        (
            &["service", "tcp", "node:entry", "1", "extra"][..],
            "unexpected extra arguments",
        ),
        // The reference must carry a NODE_REF:ENTRY_ID split.
        (
            &["service", "tcp", "node", "1"][..],
            "service tcp requires a <NODE_REF>:<ENTRY_ID> reference",
        ),
        (
            &["service", "tcp", ":entry", "1"][..],
            "peer reference must not be empty",
        ),
        (
            &["service", "tcp", "node:", "1"][..],
            "service entry id must not be empty",
        ),
        // Port syntax: 0, > 65535, non-numeric and wrong-case `auto` refused.
        (
            &["service", "tcp", "node:entry", "0"][..],
            "service tcp requires a port between 1 and 65535 or auto",
        ),
        (
            &["service", "tcp", "node:entry", "65536"][..],
            "service tcp requires a port between 1 and 65535 or auto",
        ),
        (
            &["service", "tcp", "node:entry", "abc"][..],
            "service tcp requires a port between 1 and 65535 or auto",
        ),
        (
            &["service", "tcp", "node:entry", "-1"][..],
            "service tcp requires a port between 1 and 65535 or auto",
        ),
        (
            &["service", "tcp", "node:entry", "AUTO"][..],
            "service tcp requires a port between 1 and 65535 or auto",
        ),
        (
            &["service", "tcp", "node:entry", "Auto"][..],
            "service tcp requires a port between 1 and 65535 or auto",
        ),
        (
            &["service", "tcp", "node:entry", ""][..],
            "service tcp requires a port between 1 and 65535 or auto",
        ),
        // Both list spellings validate the entry id and node reference.
        (
            &["service", "list", "node:"][..],
            "service entry id must not be empty",
        ),
        (
            &["service", "list", ":entry"][..],
            "peer reference must not be empty",
        ),
        (
            &["services", "node:"][..],
            "service entry id must not be empty",
        ),
        (
            &["services", ":entry"][..],
            "peer reference must not be empty",
        ),
        (
            &["service", "list", "bad\tpeer:entry"][..],
            "peer reference must not contain control characters",
        ),
        (
            &["services", "peer:bad\tentry"][..],
            "service entry id must not contain control characters",
        ),
    ];
    for (args, expected) in cases {
        // No server is listening; a usage error exits 2 before any connection,
        // which a daemon-not-running path (exit 3) would contradict.
        let run = run_cli_with_home(runtime.path(), Some(home.path()), args);
        assert_eq!(run.status.code(), Some(2), "args: {args:?}");
        assert_eq!(run.stdout, "", "args: {args:?}");
        assert!(
            run.stderr.contains(expected),
            "args: {args:?}, stderr: {}",
            run.stderr
        );
    }
    assert!(!home.path().join("aliases.lock").exists());
    assert!(!home.path().join("aliases.toml").exists());
    // A mistyped port value is never echoed back to the terminal.
    let echo = run_cli(runtime.path(), &["service", "tcp", "node:entry", "s3cr3t"]);
    assert_eq!(echo.status.code(), Some(2));
    assert!(
        !echo.stderr.contains("s3cr3t"),
        "mistyped value echoed: {}",
        echo.stderr
    );
}

#[test]
fn service_tcp_boundary_ports_parse_and_reach_connection() {
    // Boundary ports and `auto` pass parsing; with a full node id the command
    // connects directly and, with no server, fails as not running (exit 3).
    // A usage error (exit 2) would mean the port was rejected at parse time.
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let id_a = node_id('a');
    let reference = format!("{id_a}:entry");
    for port in ["1", "65535", "auto"] {
        let run = run_cli(runtime.path(), &["service", "tcp", &reference, port]);
        assert_eq!(
            run.status.code(),
            Some(3),
            "port {port} should reach the connection stage, stderr: {}",
            run.stderr
        );
    }
}

// ---------------------------------------------------------------------------
// service list: local groups unchanged, mapping lines appended and sorted.
// ---------------------------------------------------------------------------

#[test]
fn service_list_prints_remote_mappings_sorted_after_local_groups() {
    let id_a = node_id('a');
    let id_b = node_id('b');
    // Deliberately unsorted input; the CLI must emit (source_node_id, entry_id)
    // ascending order.
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(request.protocol, ADMIN_PROTOCOL_VERSION);
            assert_eq!(request.body, AdminRequestBody::ServiceList);
            respond(
                stream,
                &service_list_response(ADMIN_PROTOCOL_VERSION, vec![web_group()]),
            );
            let request = read_request(stream);
            assert_eq!(request.body, AdminRequestBody::TcpMappingList);
            respond(
                stream,
                &mapping_list_response(vec![
                    mapping(
                        &id_b,
                        "webui",
                        Some(50001),
                        MappingMode::Manual,
                        MappingState::Active,
                        None,
                    ),
                    mapping(
                        &id_a,
                        "shell",
                        None,
                        MappingMode::Auto,
                        MappingState::Unallocated,
                        Some("bind_failed"),
                    ),
                ]),
            );
        },
        &["service", "list"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert_eq!(
        run.stdout,
        format!(
            "{WEB_GROUP_BLOCK}\
mapping: source_node_id={id_a} entry_id=shell assigned_port=- mode=auto state=unallocated last_error=bind_failed\n\
mapping: source_node_id={id_b} entry_id=webui assigned_port=50001 mode=manual state=active last_error=-\n"
        )
    );
    assert_eq!(run.stderr, "");
}

#[test]
fn service_list_without_mappings_is_byte_identical_to_local_only_output() {
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(request.body, AdminRequestBody::ServiceList);
            respond(
                stream,
                &service_list_response(ADMIN_PROTOCOL_VERSION, vec![web_group()]),
            );
            let request = read_request(stream);
            assert_eq!(request.body, AdminRequestBody::TcpMappingList);
            respond(stream, &mapping_list_response(Vec::new()));
        },
        &["service", "list"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    // No mapping handle/list => the output carries no mapping lines at all.
    assert_eq!(run.stdout, WEB_GROUP_BLOCK);
    assert_eq!(run.stderr, "");
}

#[test]
fn service_list_reports_an_unsupported_mapping_query_without_partial_output() {
    for args in [&["service", "list"][..], &["services"][..]] {
        let run = run_cli_against(
            |stream| {
                let request = read_request(stream);
                assert_eq!(request.body, AdminRequestBody::ServiceList);
                respond(
                    stream,
                    &service_list_response(ADMIN_PROTOCOL_VERSION, vec![web_group()]),
                );
                let request = read_request(stream);
                assert_eq!(request.body, AdminRequestBody::TcpMappingList);
                respond(
                    stream,
                    &AdminResponse::error(
                        ADMIN_PROTOCOL_VERSION,
                        AdminErrorCode::UnsupportedRequest,
                        "private diagnostic",
                    ),
                );
                expect_no_more_requests(stream);
            },
            args,
        );
        assert_eq!(run.status.code(), Some(5), "stderr: {}", run.stderr);
        assert_eq!(run.stdout, "");
        assert_eq!(
            run.stderr,
            "nexcab: tcp port management is not supported by the daemon (unsupported_request)\n"
        );
    }
}

// ---------------------------------------------------------------------------
// Service details use a single group or mapping request.
// ---------------------------------------------------------------------------

#[test]
fn service_detail_requests_only_the_target_group() {
    let cases: &[(&[&str], &str)] = &[
        (&["service", "list", "web"], "web"),
        (&["services", "web"], "web"),
        (&["service", "list", "list"], "list"),
        (&["services", "list"], "list"),
        (&["service", "list", "show"], "show"),
        (&["services", "show"], "show"),
    ];
    for &(args, group_id) in cases {
        let run = run_cli_against(
            |stream| {
                let request = read_request(stream);
                assert_eq!(
                    request.body,
                    AdminRequestBody::ServiceShow {
                        group_id: group_id.to_owned(),
                    }
                );
                let mut group = web_group();
                group.group_id = group_id.to_owned();
                respond(
                    stream,
                    &AdminResponse {
                        protocol: ADMIN_PROTOCOL_VERSION,
                        body: AdminResponseBody::ServiceShow {
                            snapshot_version: 3,
                            group,
                        },
                    },
                );
                expect_no_more_requests(stream);
            },
            args,
        );
        assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
        let expected = WEB_GROUP_BLOCK
            .replacen("snapshot_version: 1", "snapshot_version: 3", 1)
            .replacen("group: web ", &format!("group: {group_id} "), 1);
        assert_eq!(run.stdout, expected, "args {args:?}");
        assert!(run.stderr.is_empty());
    }
}

#[test]
fn service_detail_mapping_form_sends_full_node_id_and_prints_six_fields() {
    let id_a = node_id('a');
    let home = tempfile::tempdir().expect("home temp dir");
    let plain = format!("{id_a}:webui");
    let with_colon = format!("{id_a}:webui:admin");
    let cases: &[(&[&str], &str)] = &[
        (&["service", "list", &plain], "webui"),
        (&["services", &with_colon], "webui:admin"),
    ];
    for &(args, entry_id) in cases {
        let mapping = mapping(
            &id_a,
            entry_id,
            Some(50001),
            MappingMode::Manual,
            MappingState::Active,
            None,
        );
        let run = run_cli_against_home(
            |stream| {
                // A full node id skips the node list and the alias lock entirely.
                let request = read_request(stream);
                assert_eq!(request.protocol, ADMIN_PROTOCOL_VERSION);
                assert_eq!(
                    request.body,
                    AdminRequestBody::TcpMappingShow {
                        source_node_id: id_a.clone(),
                        entry_id: entry_id.to_owned(),
                    }
                );
                respond(stream, &mapping_show_response(mapping));
                expect_no_more_requests(stream);
            },
            Some(home.path()),
            args,
        );
        assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
        assert_eq!(
            run.stdout,
            format!(
                "source_node_id: {id_a}\n\
entry_id: {entry_id}\n\
assigned_port: 50001\n\
mode: manual\n\
state: active\n\
last_error: -\n"
            )
        );
        assert_eq!(run.stderr, "");
    }
    assert!(!home.path().join("aliases.lock").exists());
}

#[test]
fn service_detail_resolves_display_name_short_id_and_alias_to_full_node_id() {
    let id_a = node_id('a');
    // A persisted alias plus a node list carrying the display name and the
    // short-id prefix; every reference must resolve to the full node id.
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    fs::create_dir_all(&home).expect("create home");
    fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).expect("chmod home");
    fs::write(
        home.join("aliases.toml"),
        format!("version = 1\n\n[aliases]\n\"myalias\" = \"{id_a}\"\n"),
    )
    .expect("write alias file");

    for reference in ["gpu-01", "aaaa", "myalias"] {
        let run = run_cli_against_home(
            |stream| {
                // Non-full references query the read-only node list first.
                let request = read_request(stream);
                assert_eq!(request.body, AdminRequestBody::NodeList);
                respond(
                    stream,
                    &node_list_response(vec![summary('a', Some("gpu-01"))]),
                );
                let request = read_request(stream);
                assert_eq!(
                    request.body,
                    AdminRequestBody::TcpMappingShow {
                        source_node_id: id_a.clone(),
                        entry_id: "webui".to_owned(),
                    }
                );
                respond(
                    stream,
                    &mapping_show_response(mapping(
                        &id_a,
                        "webui",
                        Some(50002),
                        MappingMode::Auto,
                        MappingState::Active,
                        None,
                    )),
                );
            },
            Some(&home),
            &["service", "list", &format!("{reference}:webui")],
        );
        assert_eq!(
            run.status.code(),
            Some(0),
            "ref {reference}: {}",
            run.stderr
        );
        assert_eq!(
            run.stdout,
            format!(
                "source_node_id: {id_a}\n\
entry_id: webui\n\
assigned_port: 50002\n\
mode: auto\n\
state: active\n\
last_error: -\n"
            )
        );
    }
}

#[test]
fn service_detail_ambiguous_or_missing_reference_sends_no_mapping_request() {
    let colliding = vec![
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
    // Ambiguous short id: the node list is queried, the reference is refused
    // and no mapping request follows.
    let ambiguous = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(request.body, AdminRequestBody::NodeList);
            respond(stream, &node_list_response(colliding.clone()));
            expect_no_more_requests(stream);
        },
        &["service", "list", "abcd:webui"],
    );
    assert_eq!(
        ambiguous.status.code(),
        Some(5),
        "stderr: {}",
        ambiguous.stderr
    );
    assert!(ambiguous.stdout.is_empty());
    assert_eq!(
        ambiguous.stderr,
        format!(
            "nexcab: ambiguous peer reference \"abcd\": matches {}, {}\n",
            "abcd".to_owned() + &"1".repeat(60),
            "abcd".to_owned() + &"2".repeat(60),
        )
    );

    // Missing reference: no alias, display name or short id matches. The
    // reference is split at the first ':' and only the node-ref part is
    // resolved, so the message names that part.
    let missing = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(request.body, AdminRequestBody::NodeList);
            respond(stream, &node_list_response(Vec::new()));
            expect_no_more_requests(stream);
        },
        &["service", "list", "ghost:webui"],
    );
    assert_eq!(missing.status.code(), Some(5), "stderr: {}", missing.stderr);
    assert!(missing.stdout.is_empty());
    assert_eq!(missing.stderr, "nexcab: peer not found: ghost\n");
}

// ---------------------------------------------------------------------------
// service tcp: manual port and restore-auto send the matching request.
// ---------------------------------------------------------------------------

#[test]
fn service_tcp_set_port_sends_request_and_prints_six_fields() {
    let id_a = node_id('a');
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(request.protocol, ADMIN_PROTOCOL_VERSION);
            assert_eq!(
                request.body,
                AdminRequestBody::TcpMappingSetPort {
                    source_node_id: id_a.clone(),
                    entry_id: "webui".to_owned(),
                    port: 50001,
                }
            );
            respond(
                stream,
                &set_port_response(mapping(
                    &id_a,
                    "webui",
                    Some(50001),
                    MappingMode::Manual,
                    MappingState::Active,
                    None,
                )),
            );
            expect_no_more_requests(stream);
        },
        &["service", "tcp", &format!("{id_a}:webui"), "50001"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert_eq!(
        run.stdout,
        format!(
            "source_node_id: {id_a}\n\
entry_id: webui\n\
assigned_port: 50001\n\
mode: manual\n\
state: active\n\
last_error: -\n"
        )
    );
    assert_eq!(run.stderr, "");
}

#[test]
fn service_tcp_auto_sends_set_auto_request() {
    let id_a = node_id('a');
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(
                request.body,
                AdminRequestBody::TcpMappingSetAuto {
                    source_node_id: id_a.clone(),
                    entry_id: "webui".to_owned(),
                }
            );
            respond(
                stream,
                &set_auto_response(mapping(
                    &id_a,
                    "webui",
                    Some(41000),
                    MappingMode::Auto,
                    MappingState::Active,
                    None,
                )),
            );
            expect_no_more_requests(stream);
        },
        &["service", "tcp", &format!("{id_a}:webui"), "auto"],
    );
    assert_eq!(run.status.code(), Some(0), "stderr: {}", run.stderr);
    assert_eq!(
        run.stdout,
        format!(
            "source_node_id: {id_a}\n\
entry_id: webui\n\
assigned_port: 41000\n\
mode: auto\n\
state: active\n\
last_error: -\n"
        )
    );
    assert_eq!(run.stderr, "");
}

// ---------------------------------------------------------------------------
// Error mapping: fixed labels keyed by code, server message discarded.
// ---------------------------------------------------------------------------

#[test]
fn tcp_mapping_errors_print_fixed_labels_and_discard_server_messages() {
    let id_a = node_id('a');
    let cases = [
        (AdminErrorCode::InvalidTcpRequest, "invalid tcp request"),
        (AdminErrorCode::TcpTargetNotFound, "tcp mapping not found"),
        (
            AdminErrorCode::TcpTargetNotTcpPort,
            "target is not a remote tcp_port mapping",
        ),
        (
            AdminErrorCode::TcpPortConflict,
            "tcp port is already assigned",
        ),
        (
            AdminErrorCode::TcpPortUnavailable,
            "tcp port is unavailable",
        ),
        (
            AdminErrorCode::TcpPoolExhausted,
            "tcp port pool is exhausted",
        ),
        (
            AdminErrorCode::UnsupportedRequest,
            "tcp port management is not supported by the daemon",
        ),
        (
            AdminErrorCode::ResponseTooLarge,
            "tcp mapping response exceeds management frame limit",
        ),
        (
            AdminErrorCode::Internal,
            "tcp port management is unavailable",
        ),
    ];
    for (code, label) in cases {
        let run = run_cli_against(
            |stream| {
                let request = read_request(stream);
                assert!(matches!(
                    request.body,
                    AdminRequestBody::TcpMappingShow { .. }
                ));
                respond(
                    stream,
                    &AdminResponse::error(
                        ADMIN_PROTOCOL_VERSION,
                        code,
                        "raw sqlite diagnostics must never reach the terminal",
                    ),
                );
            },
            &["service", "list", &format!("{id_a}:webui")],
        );
        assert_eq!(run.status.code(), Some(5), "code {code}: {}", run.stderr);
        assert!(run.stdout.is_empty(), "code {code}");
        assert_eq!(
            run.stderr,
            format!("nexcab: {label} ({code})\n"),
            "code {code}"
        );
        assert!(
            !run.stderr.contains("raw sqlite"),
            "code {code} echoed the server message"
        );
    }
}

#[test]
fn tcp_mapping_daemon_not_running_exits_three() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let id_a = node_id('a');
    // No listener at the endpoint: the mapping request fails as not running.
    let run = run_cli(
        runtime.path(),
        &["service", "list", &format!("{id_a}:webui")],
    );
    assert_eq!(run.status.code(), Some(3), "stderr: {}", run.stderr);
    assert_eq!(run.stderr, "nexcab: daemon is not running\n");
}

#[test]
fn tcp_mapping_incompatible_version_exits_four() {
    let id_a = node_id('a');
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert!(matches!(
                request.body,
                AdminRequestBody::TcpMappingShow { .. }
            ));
            respond(
                stream,
                &AdminResponse::error(
                    ADMIN_PROTOCOL_VERSION,
                    AdminErrorCode::IncompatibleVersion,
                    "incompatible management protocol version",
                ),
            );
        },
        &["service", "list", &format!("{id_a}:webui")],
    );
    assert_eq!(run.status.code(), Some(4), "stderr: {}", run.stderr);
    assert!(run.stdout.is_empty());
    assert!(
        run.stderr
            .contains("incompatible management protocol version"),
        "stderr: {}",
        run.stderr
    );
}

// ---------------------------------------------------------------------------
// Alias lock busy: a non-full reference waits on the held lock and exits 6.
// ---------------------------------------------------------------------------

struct HeldAliasLock {
    file: std::fs::File,
}

impl HeldAliasLock {
    fn acquire(home: &Path) -> Self {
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

#[test]
fn service_tcp_alias_lock_busy_exits_six() {
    let home_root = tempfile::tempdir().expect("home temp dir");
    let home = home_root.path().join("home");
    // The test holds the exclusive alias lock; the CLI must wait the bounded
    // interval and then exit 6 without connecting or writing the store.
    let _lock = HeldAliasLock::acquire(&home);
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let run = run_cli_with_home(
        runtime.path(),
        Some(&home),
        &["service", "list", "myalias:webui"],
    );
    assert_eq!(run.status.code(), Some(6), "stderr: {}", run.stderr);
    assert!(run.stdout.is_empty());
    assert!(
        run.stderr.contains("alias lock is busy") && run.stderr.contains("retry the command"),
        "stderr: {}",
        run.stderr
    );
}
