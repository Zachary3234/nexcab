#![cfg(unix)]

//! CLI tests for service discovery and mapping management. The harness spawns the real `nexcab` binary against a fake
//! Unix-socket management server so request encoding, peer references, output
//! formatting and exit codes are observed end to end.

use std::os::unix::net::UnixStream;
use std::path::Path;
use std::process::{Command, ExitStatus};
use std::thread;

use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminErrorCode, AdminProtocolVersion, AdminRequest, AdminRequestBody,
    AdminResponse, AdminResponseBody, CatalogAccess, CatalogEntry, CatalogGroup, CatalogNode,
    CatalogQuery, MappingMode, MappingState, NodeConnectionState, NodeOfflineReason,
    NodeSummaryView, ServiceCatalog, ServiceEndpointType, ServiceEntryView, ServiceGroupView,
    ServiceVisibility, TcpMappingView, decode_request, encode_response,
};
use nexcab_protocol::frame::{read_frame, write_frame};
use nexcab_protocol::message::ServiceStatus;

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

fn catalog_response(entries: Vec<CatalogEntry>, cached: bool) -> AdminResponse {
    let groups = if entries.is_empty() {
        vec![]
    } else {
        vec![CatalogGroup {
            group_id: "tools".into(),
            name: "Tools".into(),
            enabled: true,
            entries,
        }]
    };
    AdminResponse {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminResponseBody::ServiceCatalog {
            catalog: ServiceCatalog {
                snapshot_version: 7,
                gateway: "[::]:6543".into(),
                local: vec![],
                remote: vec![CatalogNode {
                    node: NodeSummaryView {
                        node_id: node_id('a'),
                        name: "Main / 北京".into(),
                        alias: None,
                        state: if cached {
                            NodeConnectionState::Offline
                        } else {
                            NodeConnectionState::Online
                        },
                        offline_reason: cached.then_some(NodeOfflineReason::DialFailed),
                    },
                    cached,
                    reference: Some("Main / 北京".into()),
                    groups,
                }],
            },
        },
    }
}

fn target_query(peer: &str, target: &str, group_only: bool) -> AdminRequestBody {
    AdminRequestBody::ServiceCatalog {
        query: CatalogQuery::Target {
            peer: peer.into(),
            target: target.into(),
            group_only,
        },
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

/// The detailed local group output, including the original configuration.
const WEB_GROUP_BLOCK: &str = "snapshot_version: 1\n\
group: web (Web) visibility=shared enabled=true\n  \
entry: api (Web API) endpoint_type=http_path endpoint=/web/ upstream=http://127.0.0.1:8080/v1/ visibility=shared auth=false\n";

// ---------------------------------------------------------------------------
// Usage errors: every syntax check happens before connecting, so a malformed
// argument exits 2 without a daemon connection.
// ---------------------------------------------------------------------------

#[test]
fn service_mapping_usage_errors_exit_two_without_connecting() {
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let home = tempfile::tempdir().expect("home temp dir");
    let cases = [
        // `service set` requires both arguments.
        (
            &["service", "set"][..],
            "service set requires <NODE:ENTRY> --port <PORT|auto>",
        ),
        (
            &["service", "set", "node:entry"][..],
            "service set requires <NODE:ENTRY> --port <PORT|auto>",
        ),
        (
            &["service", "set", "node:entry", "--port"][..],
            "service set requires <NODE:ENTRY> --port <PORT|auto>",
        ),
        (
            &["service", "set", "node:entry", "5200"][..],
            "service set requires <NODE:ENTRY> --port <PORT|auto>",
        ),
        (
            &["service", "set", "node:entry", "--port", "--help"][..],
            "service set --port requires a port between 1 and 65535 or auto",
        ),
        (
            &[
                "service",
                "set",
                "node:entry",
                "--port",
                "5200",
                "--port",
                "auto",
            ][..],
            "unexpected extra arguments",
        ),
        (
            &["service", "tcp", "node:entry", "5200"][..],
            "unknown service subcommand: tcp",
        ),
        (
            &["service", "set", "node:entry", "--port", "1", "extra"][..],
            "unexpected extra arguments",
        ),
        // The reference must carry a NODE_REF:ENTRY_ID split.
        (
            &["service", "set", "node", "--port", "1"][..],
            "service set requires a <NODE_REF>:<ENTRY_ID> reference",
        ),
        (
            &["service", "set", "--help", "--port", "1"][..],
            "service set requires a <NODE_REF>:<ENTRY_ID> reference",
        ),
        (
            &["service", "set", ":entry", "--port", "1"][..],
            "peer reference must not be empty",
        ),
        (
            &["service", "set", "node:", "--port", "1"][..],
            "service entry id must not be empty",
        ),
        // Port syntax: 0, > 65535, non-numeric and wrong-case `auto` refused.
        (
            &["service", "set", "node:entry", "--port", "0"][..],
            "service set --port requires a port between 1 and 65535 or auto",
        ),
        (
            &["service", "set", "node:entry", "--port", "65536"][..],
            "service set --port requires a port between 1 and 65535 or auto",
        ),
        (
            &["service", "set", "node:entry", "--port", "abc"][..],
            "service set --port requires a port between 1 and 65535 or auto",
        ),
        (
            &["service", "set", "node:entry", "--port", "-1"][..],
            "service set --port requires a port between 1 and 65535 or auto",
        ),
        (
            &["service", "set", "node:entry", "--port", "AUTO"][..],
            "service set --port requires a port between 1 and 65535 or auto",
        ),
        (
            &["service", "set", "node:entry", "--port", "Auto"][..],
            "service set --port requires a port between 1 and 65535 or auto",
        ),
        (
            &["service", "set", "node:entry", "--port", ""][..],
            "service set --port requires a port between 1 and 65535 or auto",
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
    assert!(
        std::fs::read_dir(home.path())
            .expect("read isolated home")
            .next()
            .is_none()
    );
    // A mistyped port value is never echoed back to the terminal.
    let echo = run_cli(
        runtime.path(),
        &["service", "set", "node:entry", "--port", "s3cr3t"],
    );
    assert_eq!(echo.status.code(), Some(2));
    assert!(
        !echo.stderr.contains("s3cr3t"),
        "mistyped value echoed: {}",
        echo.stderr
    );
}

#[test]
fn service_set_boundary_ports_parse_and_reach_connection() {
    // Boundary ports and `auto` pass parsing; with a full node id the command
    // connects directly and, with no server, fails as not running (exit 3).
    // A usage error (exit 2) would mean the port was rejected at parse time.
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let id_a = node_id('a');
    let reference = format!("{id_a}:entry");
    for (target, port) in [
        (reference.as_str(), "1"),
        (reference.as_str(), "65535"),
        (reference.as_str(), "auto"),
        ("--nas:web", "5200"),
    ] {
        let run = run_cli(runtime.path(), &["service", "set", target, "--port", port]);
        assert_eq!(
            run.status.code(),
            Some(3),
            "port {port} should reach the connection stage, stderr: {}",
            run.stderr
        );
    }
    let reordered = run_cli(
        runtime.path(),
        &["service", "set", "--port", "5200", "--nas:web"],
    );
    assert_eq!(reordered.status.code(), Some(3), "{}", reordered.stderr);
}

// ---------------------------------------------------------------------------
// Service catalog queries and local group details.
// ---------------------------------------------------------------------------

#[test]
fn catalog_combines_remote_http_tcp_and_marks_cached_addresses_unavailable() {
    for cached in [false, true] {
        let run = run_cli_against(
            |stream| {
                let request = read_request(stream);
                assert_eq!(request.protocol, ADMIN_PROTOCOL_VERSION);
                assert_eq!(
                    request.body,
                    AdminRequestBody::ServiceCatalog {
                        query: CatalogQuery::All
                    }
                );
                let entries = vec![
                    CatalogEntry {
                        entry_id: "api".into(),
                        name: "Web\nAPI".into(),
                        status: ServiceStatus::Healthy,
                        access: CatalogAccess::HttpPath {
                            endpoint: "/web/%2f/".into(),
                        },
                    },
                    CatalogEntry {
                        entry_id: "shell".into(),
                        name: "SSH".into(),
                        status: ServiceStatus::Unknown,
                        access: CatalogAccess::TcpPort {
                            ready: false,
                            mapping: Some(mapping(
                                &node_id('a'),
                                "shell",
                                None,
                                MappingMode::Auto,
                                MappingState::Unallocated,
                                Some("bind_failed"),
                            )),
                        },
                    },
                ];
                respond(stream, &catalog_response(entries, cached));
                expect_no_more_requests(stream);
            },
            &["services"],
        );
        assert_eq!(run.status.code(), Some(0), "{}", run.stderr);
        let state = if cached {
            "offline offline_reason=dial_failed (cached)"
        } else {
            "online"
        };
        let suffix = if cached { " (unavailable)" } else { "" };
        assert_eq!(
            run.stdout,
            format!(
                "snapshot_version: 7\n\nlocal:\n\nremote: Main / 北京 alias=- state={state}\n  group: tools (Tools)\n    entry: http://[::1]:6543/node:Main%20%2F%20%E5%8C%97%E4%BA%AC/api/web/%2f/{suffix} id=api (Web API) endpoint_type=http_path status=healthy\n    entry: - (unavailable) id=shell (SSH) endpoint_type=tcp_port mode=auto state=unallocated last_error=bind_failed\n"
            )
        );
    }
}

#[test]
fn catalog_reports_old_daemon_and_frame_errors_without_partial_output() {
    for (protocol, code, exit, label) in [
        (
            AdminProtocolVersion::new(1, 0),
            AdminErrorCode::UnsupportedRequest,
            4,
            "Upgrade nexcabd",
        ),
        (
            ADMIN_PROTOCOL_VERSION,
            AdminErrorCode::UnsupportedRequest,
            5,
            "Upgrade nexcabd",
        ),
        (
            ADMIN_PROTOCOL_VERSION,
            AdminErrorCode::ResponseTooLarge,
            5,
            "exceeds management frame limit",
        ),
        (
            ADMIN_PROTOCOL_VERSION,
            AdminErrorCode::ServiceNotFound,
            5,
            "service not found",
        ),
    ] {
        let run = run_cli_against(
            |stream| {
                assert_eq!(read_request(stream).body, target_query("nas", "web", false));
                respond(
                    stream,
                    &AdminResponse::error(protocol, code, "private diagnostic"),
                );
                expect_no_more_requests(stream);
            },
            &["service", "list", "nas:web"],
        );
        assert_eq!(run.status.code(), Some(exit));
        assert!(run.stdout.is_empty());
        assert!(run.stderr.contains(label), "{}", run.stderr);
        assert!(!run.stderr.contains("private diagnostic"));
    }
}

#[test]
fn bare_target_prefers_local_group_and_explicit_node_skips_local_lookup() {
    for args in [
        &["service", "list", "--node", "nas"][..],
        &["services", "--node", "nas"][..],
        &["services", "--node", "--nas"],
        &["services", "nas"],
        &["service", "list", "nas"],
    ] {
        let run = run_cli_against(
            |stream| {
                if !args.contains(&"--node") {
                    assert_eq!(
                        read_request(stream).body,
                        AdminRequestBody::ServiceShow {
                            group_id: "nas".into()
                        }
                    );
                    respond(
                        stream,
                        &AdminResponse::error(
                            ADMIN_PROTOCOL_VERSION,
                            AdminErrorCode::ServiceNotFound,
                            "hidden diagnostic",
                        ),
                    );
                }
                assert_eq!(
                    read_request(stream).body,
                    AdminRequestBody::ServiceCatalog {
                        query: CatalogQuery::Node {
                            peer: args.last().unwrap().to_string(),
                        }
                    }
                );
                respond(stream, &catalog_response(vec![], false));
                expect_no_more_requests(stream);
            },
            args,
        );
        assert_eq!(run.status.code(), Some(0));
        assert_eq!(
            run.stdout,
            "remote: Main / 北京 alias=- state=online\n  (no shared services)\n"
        );
    }
}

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
                        protocol: AdminProtocolVersion::new(1, 0),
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
fn service_target_preserves_original_reference_and_colons_and_prints_context() {
    let full = node_id('a');
    for (peer, option, prefix) in [
        ("Main Office", None, &["service", "list"][..]),
        ("aaaa", None, &["service", "list"]),
        ("NAS.Home", Some("--group"), &["service", "list"]),
        ("NAS.Home", Some("--group"), &["services"]),
        ("--nas", Some("--group"), &["service", "list"]),
        ("--nas", None, &["services"]),
        ("--nas", Some("--entry"), &["service", "list"]),
        ("--nas", Some("--entry"), &["services"]),
        (full.as_str(), None, &["service", "list"]),
    ] {
        let target = format!("{peer}:webui:admin");
        let mut args = prefix.to_vec();
        args.extend(option);
        args.push(&target);
        let run = run_cli_against(
            |stream| {
                let expected = if option == Some("--entry") {
                    AdminRequestBody::ServiceCatalog {
                        query: CatalogQuery::Entry {
                            peer: peer.to_owned(),
                            entry_id: "webui:admin".to_owned(),
                        },
                    }
                } else {
                    target_query(peer, "webui:admin", option == Some("--group"))
                };
                assert_eq!(read_request(stream).body, expected);
                let entries = vec![CatalogEntry {
                    entry_id: "webui:admin".into(),
                    name: "Admin".into(),
                    status: ServiceStatus::Unknown,
                    access: CatalogAccess::TcpPort {
                        ready: true,
                        mapping: Some(mapping(
                            &full,
                            "webui:admin",
                            Some(50001),
                            MappingMode::Manual,
                            MappingState::Active,
                            None,
                        )),
                    },
                }];
                respond(stream, &catalog_response(entries, false));
                expect_no_more_requests(stream);
            },
            &args,
        );
        assert_eq!(run.status.code(), Some(0), "{}", run.stderr);
        assert_eq!(
            run.stdout,
            "remote: Main / 北京 alias=- state=online\n  group: tools (Tools)\n    entry: 127.0.0.1:50001 id=webui:admin (Admin) endpoint_type=tcp_port mode=manual state=active\n"
        );
    }
}

#[test]
fn mapping_reference_errors_use_fixed_text_and_do_not_retry() {
    let cases: &[(&[&str], AdminRequestBody, AdminErrorCode, &str)] = &[
        (
            &["service", "list", "abcd:webui"],
            target_query("abcd", "webui", false),
            AdminErrorCode::AmbiguousNodeReference,
            "ambiguous node reference. Use the full node id",
        ),
        (
            &["service", "list", "ghost:webui"],
            target_query("ghost", "webui", false),
            AdminErrorCode::NodeNotFound,
            "node not found",
        ),
        (
            &["service", "set", "prod:webui:admin", "--port", "50001"],
            AdminRequestBody::TcpMappingSetPort {
                source_node_ref: "prod".to_owned(),
                entry_id: "webui:admin".to_owned(),
                port: 50001,
            },
            AdminErrorCode::AmbiguousNodeReference,
            "ambiguous node reference. Use the full node id",
        ),
        (
            &["service", "set", "prod:webui:admin", "--port", "auto"],
            AdminRequestBody::TcpMappingSetAuto {
                source_node_ref: "prod".to_owned(),
                entry_id: "webui:admin".to_owned(),
            },
            AdminErrorCode::AmbiguousNodeReference,
            "ambiguous node reference. Use the full node id",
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
                        format!("PRIVATE_CANDIDATES {} {}", node_id('a'), node_id('c')),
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

// ---------------------------------------------------------------------------
// service set: manual port and restore-auto send the matching request.
// ---------------------------------------------------------------------------

#[test]
fn service_set_set_port_sends_request_and_prints_six_fields() {
    let id_a = node_id('a');
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(request.protocol, ADMIN_PROTOCOL_VERSION);
            assert_eq!(
                request.body,
                AdminRequestBody::TcpMappingSetPort {
                    source_node_ref: id_a.clone(),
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
        &[
            "service",
            "set",
            &format!("{id_a}:webui"),
            "--port",
            "50001",
        ],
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
fn service_set_auto_sends_set_auto_request() {
    let id_a = node_id('a');
    let run = run_cli_against(
        |stream| {
            let request = read_request(stream);
            assert_eq!(
                request.body,
                AdminRequestBody::TcpMappingSetAuto {
                    source_node_ref: id_a.clone(),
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
        &["service", "set", &format!("{id_a}:webui"), "--port", "auto"],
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
                    AdminRequestBody::TcpMappingSetAuto { .. }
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
            &["service", "set", &format!("{id_a}:webui"), "--port", "auto"],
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
        &["service", "set", &format!("{id_a}:webui"), "--port", "auto"],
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
                AdminRequestBody::TcpMappingSetAuto { .. }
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
        &["service", "set", &format!("{id_a}:webui"), "--port", "auto"],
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
