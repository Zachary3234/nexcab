//! Admin IPC integration tests for node references, aliases, diagnostic visibility,
//! unavailable-state reporting, bounded response size and output redaction.

#![cfg(unix)]

use std::sync::{Arc, Mutex};
use std::thread;

use nexcab_client::{AdminClient, AdminError};
use nexcab_daemon::admin::AdminServer;
use nexcab_daemon::enrollment::EnrollmentStore;
use nexcab_daemon::identity::Identity;
use nexcab_daemon::node::NodeManager;
use nexcab_platform::{AdminEndpoint, IpcStream};
use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminErrorCode, AdminProtocolVersion, AdminRequest, AdminRequestBody,
    AdminResponse, AdminResponseBody, DaemonStatus, NodeConnectionState, NodeDetailView,
    NodeOfflineReason, NodeSummaryView, decode_response, encode_request, encode_response,
};
use nexcab_protocol::frame::{read_frame, write_frame};

const ACTIVE_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const ACTIVE_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";
const REVOKED: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const PENDING: &str = "4444444444444444444444444444444444444444444444444444444444444444";
const UNKNOWN: &str = "9999999999999999999999999999999999999999999999999999999999999999";

const SECRET_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5SECRETPUBLICKEY";
const SECRET_ADDRESS: &str = "192.168.1.10:5022";
const SECRET_PIN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn sample_status() -> DaemonStatus {
    DaemonStatus {
        software_version: "0.1.0".to_owned(),
        node_id: "a".repeat(64),
        schema_version: 3,
    }
}

fn new_nodes(temp: &tempfile::TempDir) -> (Arc<NodeManager>, std::path::PathBuf) {
    let home = temp.path().join("home");
    std::fs::create_dir_all(&home).expect("home");
    let identity = Identity::load_or_create(&home.join("identity")).expect("identity");
    let db = home.join("nexcab.sqlite");
    nexcab_daemon::storage::create_database(&db, identity.node_id())
        .expect("create complete v1 database");
    let store = Arc::new(Mutex::new(
        EnrollmentStore::open(&db).expect("enrollment store"),
    ));
    let nodes = Arc::new(NodeManager::new(store, &identity).expect("node manager"));
    (nodes, db)
}

fn seed(connection: &rusqlite::Connection, node_id: &str, name: &str, key: &str, addresses: &str) {
    connection
        .execute(
            "INSERT INTO peers (node_id, key, name, addresses) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![node_id, key, name, addresses],
        )
        .expect("insert peer");
}

fn relation(connection: &rusqlite::Connection, peer: &str, direction: &str, state: &str) {
    connection
        .execute(
            "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
             VALUES (?1, ?2, ?3, 1, ?4, 'op-1')",
            rusqlite::params![
                peer,
                direction,
                state,
                format!("{}{direction}", "g".repeat(63))
            ],
        )
        .expect("insert relation");
}

fn raw_request(
    stream: &mut IpcStream,
    protocol: AdminProtocolVersion,
    body: AdminRequestBody,
) -> (AdminResponse, Vec<u8>) {
    let payload = encode_request(&AdminRequest { protocol, body }).expect("encode request");
    write_frame(stream, &payload).expect("write request frame");
    let payload = read_frame(stream)
        .expect("read response frame")
        .expect("response");
    let response = decode_response(&payload).expect("decode response");
    (response, payload)
}

#[test]
fn node_queries_have_no_minor_gate_and_future_minor_clamps_to_baseline() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (nodes, _db) = new_nodes(&temp);
    let runtime = tempfile::tempdir().expect("runtime");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status())
        .expect("bind")
        .with_nodes(nodes);
    let v12 = AdminProtocolVersion::new(1, 2);

    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve one connection"));
        let mut stream = IpcStream::connect(&endpoint).expect("connect raw stream");

        // A same-major future minor is clamped: responses carry the server version.
        let (response, _) = raw_request(&mut stream, v12, AdminRequestBody::Status);
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        assert!(matches!(response.body, AdminResponseBody::Status { .. }));

        let (response, _) = raw_request(&mut stream, v12, AdminRequestBody::NodeList);
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        assert_eq!(
            response.body,
            AdminResponseBody::NodeList { nodes: vec![] },
            "fresh node has no active relations"
        );
        let (response, _) = raw_request(
            &mut stream,
            v12,
            AdminRequestBody::NodeShow {
                peer: ACTIVE_A.to_owned(),
            },
        );
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        assert!(matches!(
            response.body,
            AdminResponseBody::Error {
                code: AdminErrorCode::NodeNotFound,
                ..
            }
        ));

        let (response, _) = raw_request(
            &mut stream,
            ADMIN_PROTOCOL_VERSION,
            AdminRequestBody::NodeList,
        );
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        assert_eq!(
            response.body,
            AdminResponseBody::NodeList { nodes: vec![] },
            "fresh node has no active relations"
        );

        drop(stream);
        let served = handle.join().expect("server thread");
        assert_eq!(served, 4);
    });
}

#[test]
fn node_list_without_node_manager_reports_internal() {
    let runtime = tempfile::tempdir().expect("runtime");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status()).expect("bind");
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve"));
        let mut client = AdminClient::connect(&endpoint).expect("connect");
        match client.node_list() {
            Err(AdminError::ServerError { code, message }) => {
                assert_eq!(code, AdminErrorCode::Internal);
                assert!(message.contains("node enrollment manager is unavailable"));
            }
            other => panic!("unexpected node_list outcome: {other:?}"),
        }
        drop(client);
        assert_eq!(handle.join().expect("server thread"), 1);
    });
}

#[test]
fn node_queries_list_only_active_relations_and_redact_sensitive_fields() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (nodes, db) = new_nodes(&temp);
    {
        let connection = rusqlite::Connection::open(&db).expect("seed connection");
        seed(
            &connection,
            ACTIVE_A,
            "alpha-node",
            SECRET_KEY,
            SECRET_ADDRESS,
        );
        seed(&connection, ACTIVE_B, "", "", "");
        seed(
            &connection,
            REVOKED,
            "revoked-node",
            SECRET_KEY,
            SECRET_ADDRESS,
        );
        seed(
            &connection,
            PENDING,
            "pending-node",
            SECRET_KEY,
            SECRET_ADDRESS,
        );
        relation(&connection, ACTIVE_A, "inbound", "active");
        relation(&connection, ACTIVE_A, "outbound", "active");
        relation(&connection, ACTIVE_B, "inbound", "active");
        relation(&connection, REVOKED, "outbound", "revoked");
        relation(&connection, PENDING, "outbound", "pending");
    }

    let runtime = tempfile::tempdir().expect("runtime");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status())
        .expect("bind")
        .with_nodes(Arc::clone(&nodes));
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve"));
        let mut client = AdminClient::connect(&endpoint).expect("connect");

        let listed = client.node_list().expect("node list");
        assert_eq!(
            listed,
            vec![
                NodeSummaryView {
                    node_id: ACTIVE_A.to_owned(),
                    name: "alpha-node".to_owned(),
                    alias: None,
                    state: NodeConnectionState::Unavailable,
                    offline_reason: None,
                },
                NodeSummaryView {
                    node_id: ACTIVE_B.to_owned(),
                    name: "node-22222222".to_owned(),
                    alias: None,
                    state: NodeConnectionState::Unavailable,
                    offline_reason: None,
                },
            ],
            "only active relations are listed; revoked/pending peers are omitted"
        );
        let detail = client.node_show(ACTIVE_A).expect("node show active");
        assert_eq!(
            detail,
            NodeDetailView {
                node_id: ACTIVE_A.to_owned(),
                name: "alpha-node".to_owned(),
                alias: None,
                state: NodeConnectionState::Unavailable,
                offline_reason: None,
            }
        );
        // A single active direction still makes the node visible; the view
        // carries only the allowlisted diagnostic fields.
        let detail_b = client.node_show(ACTIVE_B).expect("node show second");
        assert_eq!(
            detail_b,
            NodeDetailView {
                node_id: ACTIVE_B.to_owned(),
                name: "node-22222222".to_owned(),
                alias: None,
                state: NodeConnectionState::Unavailable,
                offline_reason: None,
            }
        );

        drop(client);
        assert_eq!(handle.join().expect("server thread"), 3);
    });

    // Revoked, pending, unknown and malformed peers are reported consistently.
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve"));
        let mut client = AdminClient::connect(&endpoint).expect("connect");
        for peer in [REVOKED, PENDING, UNKNOWN] {
            match client.node_show(peer) {
                Err(AdminError::ServerError { code, message }) => {
                    assert_eq!(code, AdminErrorCode::NodeNotFound, "peer {peer}");
                    assert_eq!(message, "no active relation for peer", "peer {peer}");
                }
                other => panic!("unexpected node_show({peer}) outcome: {other:?}"),
            }
        }
        drop(client);
        assert_eq!(handle.join().expect("server thread"), 3);
    });
    for peer in [String::new(), "bad\tref".to_owned(), "名".repeat(256)] {
        thread::scope(|scope| {
            let handle = scope.spawn(|| server.serve_one().expect("serve"));
            let mut client = AdminClient::connect(&endpoint).expect("connect");
            match client.node_show(&peer) {
                Err(AdminError::ServerError { code, message }) => {
                    assert_eq!(code, AdminErrorCode::InvalidNodeRequest, "peer {peer}");
                    assert_eq!(message, "invalid node request", "peer {peer}");
                }
                other => panic!("unexpected node_show({peer}) outcome: {other:?}"),
            }
            drop(client);
            assert_eq!(handle.join().expect("server thread"), 1);
        });
    }

    // Wire-level redaction: no address, public key or pin ever appears in a
    // node response, and the decoded view carries no such field.
    let encoded_list = encode_response(&AdminResponse {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminResponseBody::NodeList {
            nodes: nodes.node_list().expect("list"),
        },
    })
    .expect("encode list");
    let encoded_show = encode_response(&AdminResponse {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminResponseBody::NodeShow {
            node: nodes.node_show(ACTIVE_A).expect("show"),
        },
    })
    .expect("encode show");
    for encoded in [&encoded_list, &encoded_show] {
        let text = String::from_utf8_lossy(encoded);
        for secret in [SECRET_KEY, SECRET_ADDRESS, SECRET_PIN] {
            assert!(!text.contains(secret), "response leaked {secret}");
        }
        for field in [
            "address",
            "addresses",
            "pin",
            "key",
            "public_key",
            "token",
            "error",
        ] {
            assert!(
                !text.contains(field),
                "node response unexpectedly carries field {field}"
            );
        }
    }
    assert_eq!(nodes.node_list().expect("list").len(), 2);
}

#[test]
fn oversized_node_list_returns_response_too_large_and_connection_stays_usable() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (nodes, db) = new_nodes(&temp);
    {
        let mut connection = rusqlite::Connection::open(&db).expect("seed connection");
        let tx = connection.transaction().expect("transaction");
        for index in 1..=900u64 {
            let node_id = format!("{index:064x}");
            tx.execute(
                "INSERT INTO peers (node_id, key, name, addresses) VALUES (?1, '', ?2, '')",
                rusqlite::params![node_id, format!("node-{index:04}")],
            )
            .expect("insert peer");
            tx.execute(
                "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
                 VALUES (?1, 'inbound', 'active', 1, 'grant', 'op-1')",
                rusqlite::params![node_id],
            )
            .expect("insert relation");
        }
        tx.commit().expect("commit");
    }

    let runtime = tempfile::tempdir().expect("runtime");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status())
        .expect("bind")
        .with_nodes(Arc::clone(&nodes));
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve"));
        let mut client = AdminClient::connect(&endpoint).expect("connect");
        match client.node_list() {
            Err(AdminError::ServerError { code, message }) => {
                assert_eq!(code, AdminErrorCode::ResponseTooLarge);
                assert!(message.contains("node list response exceeds management frame limit"));
            }
            other => panic!("unexpected oversized node_list outcome: {other:?}"),
        }
        // The connection remains usable for a bounded single-node query.
        let detail = client
            .node_show(&format!("{:064x}", 1u64))
            .expect("node show");
        assert_eq!(detail.node_id, format!("{:064x}", 1u64));
        assert_eq!(detail.name, "node-0001");
        drop(client);
        assert_eq!(handle.join().expect("server thread"), 2);
    });
}

#[test]
fn storage_failure_on_node_diagnostics_returns_fixed_safe_error() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (nodes, db) = new_nodes(&temp);
    {
        let connection = rusqlite::Connection::open(&db).expect("seed connection");
        seed(
            &connection,
            ACTIVE_A,
            "alpha-node",
            SECRET_KEY,
            SECRET_ADDRESS,
        );
        relation(&connection, ACTIVE_A, "inbound", "active");
    }
    // Simulate a storage failure on the diagnostics read path: the relations
    // table disappears after the daemon opened its store.
    {
        let connection = rusqlite::Connection::open(&db).expect("fault connection");
        connection
            .execute("DROP TABLE relations", [])
            .expect("drop relations table");
    }

    let runtime = tempfile::tempdir().expect("runtime");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status())
        .expect("bind")
        .with_nodes(Arc::clone(&nodes));
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve"));
        let mut stream = IpcStream::connect(&endpoint).expect("connect raw stream");
        for body in [
            AdminRequestBody::NodeList,
            AdminRequestBody::NodeShow {
                peer: ACTIVE_A.to_owned(),
            },
        ] {
            let (response, payload) = raw_request(&mut stream, ADMIN_PROTOCOL_VERSION, body);
            assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
            match response.body {
                AdminResponseBody::Error { code, message } => {
                    assert_eq!(code, AdminErrorCode::Internal);
                    assert_eq!(
                        message, "node diagnostics are unavailable",
                        "diagnostic storage failures must use a fixed safe message"
                    );
                }
                other => panic!("unexpected storage-failure response: {other:?}"),
            }
            let text = String::from_utf8_lossy(&payload);
            for raw in [
                "no such table",
                "relations",
                "sqlite",
                "SQLITE",
                SECRET_ADDRESS,
                SECRET_KEY,
            ] {
                assert!(
                    !text.contains(raw),
                    "diagnostic error frame leaked raw detail {raw}: {text}"
                );
            }
        }
        // The connection stays usable after the bounded error responses.
        let (response, _) = raw_request(
            &mut stream,
            ADMIN_PROTOCOL_VERSION,
            AdminRequestBody::Status,
        );
        assert!(matches!(response.body, AdminResponseBody::Status { .. }));
        drop(stream);
        assert_eq!(handle.join().expect("server thread"), 3);
    });
}

#[test]
fn concurrent_unlink_and_node_queries_never_expose_revoked_node_after_completion() {
    use std::sync::{Barrier, mpsc};
    use std::time::{Duration, Instant};

    let temp = tempfile::tempdir().expect("tempdir");
    let (nodes, db) = new_nodes(&temp);
    {
        let connection = rusqlite::Connection::open(&db).expect("seed connection");
        seed(
            &connection,
            ACTIVE_A,
            "alpha-node",
            SECRET_KEY,
            SECRET_ADDRESS,
        );
        seed(&connection, ACTIVE_B, "", "", "");
        relation(&connection, ACTIVE_A, "inbound", "active");
        relation(&connection, ACTIVE_A, "outbound", "active");
        relation(&connection, ACTIVE_B, "inbound", "active");
    }
    let runtime = tempfile::tempdir().expect("runtime");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status())
        .expect("bind")
        .with_nodes(Arc::clone(&nodes));

    let expected_a = NodeSummaryView {
        node_id: ACTIVE_A.to_owned(),
        name: "alpha-node".to_owned(),
        alias: None,
        state: NodeConnectionState::Unavailable,
        offline_reason: None,
    };
    let expected_b = NodeSummaryView {
        node_id: ACTIVE_B.to_owned(),
        name: "node-22222222".to_owned(),
        alias: None,
        state: NodeConnectionState::Unavailable,
        offline_reason: None,
    };

    thread::scope(|scope| {
        let serve = scope.spawn(|| server.serve_one().expect("serve"));
        let mut stream = IpcStream::connect(&endpoint).expect("connect raw stream");
        let barrier = std::sync::Arc::new(Barrier::new(2));
        let (done_tx, done_rx) = mpsc::channel::<usize>();
        let unlink_nodes = Arc::clone(&nodes);
        let unlink_barrier = std::sync::Arc::clone(&barrier);
        let unlink = scope.spawn(move || {
            unlink_barrier.wait();
            let revoked = unlink_nodes
                .unlink(ACTIVE_A, None)
                .expect("concurrent unlink");
            let _ = done_tx.send(revoked.len());
        });

        // Queries start before the revocation barrier releases.
        let (pre, pre_payload) = raw_request(
            &mut stream,
            ADMIN_PROTOCOL_VERSION,
            AdminRequestBody::NodeList,
        );
        assert_eq!(
            pre.body,
            AdminResponseBody::NodeList {
                nodes: vec![expected_a.clone(), expected_b.clone()]
            }
        );
        assert!(!String::from_utf8_lossy(&pre_payload).contains(SECRET_ADDRESS));
        barrier.wait();

        let deadline = Instant::now() + Duration::from_secs(10);
        let mut unlink_done = false;
        let mut post_done_queries = 0usize;
        let mut a_ever_absent = false;
        let mut observed = 0usize;
        let revoked = loop {
            if !unlink_done && let Ok(count) = done_rx.try_recv() {
                unlink_done = true;
                assert_eq!(count, 2, "both directed edges revoked");
            }
            if unlink_done && post_done_queries >= 8 {
                break 2usize;
            }
            let (response, payload) = raw_request(
                &mut stream,
                ADMIN_PROTOCOL_VERSION,
                AdminRequestBody::NodeList,
            );
            let AdminResponseBody::NodeList { nodes } = response.body else {
                panic!("unexpected node_list body: {:?}", response.body);
            };
            assert!(
                nodes.contains(&expected_b),
                "unrelated active node must stay visible: {nodes:?}"
            );
            let a_present = nodes.contains(&expected_a);
            if a_present {
                assert!(
                    !a_ever_absent,
                    "revoked node reappeared after disappearing: {nodes:?}"
                );
            } else {
                a_ever_absent = true;
            }
            assert!(!a_present || nodes.len() == 2);
            observed += 1;
            assert!(
                !nodes
                    .iter()
                    .any(|node| node.node_id != ACTIVE_A && node.node_id != ACTIVE_B),
                "unexpected node in list: {nodes:?}"
            );
            let text = String::from_utf8_lossy(&payload);
            for raw in [
                SECRET_ADDRESS,
                SECRET_KEY,
                "directions",
                "address\"",
                "pin\"",
            ] {
                assert!(!text.contains(raw), "query wire leaked {raw}");
            }
            if unlink_done {
                post_done_queries += 1;
            }
            assert!(
                Instant::now() < deadline,
                "concurrent query loop timed out (observed={observed})"
            );
        };
        assert_eq!(revoked, 2);
        assert!(observed >= 8);
        assert!(
            a_ever_absent,
            "revoked node must disappear before the post-unlink queries complete"
        );

        // Fresh queries after revocation completion: revoked node is hidden and
        // reported as not found; the surviving single-direction node remains.
        let (after_list, _) = raw_request(
            &mut stream,
            ADMIN_PROTOCOL_VERSION,
            AdminRequestBody::NodeList,
        );
        assert_eq!(
            after_list.body,
            AdminResponseBody::NodeList {
                nodes: vec![expected_b.clone()]
            }
        );
        let (after_show, _) = raw_request(
            &mut stream,
            ADMIN_PROTOCOL_VERSION,
            AdminRequestBody::NodeShow {
                peer: ACTIVE_A.to_owned(),
            },
        );
        assert_eq!(
            after_show.body,
            AdminResponseBody::Error {
                code: AdminErrorCode::NodeNotFound,
                message: "no active relation for peer".to_owned(),
            }
        );
        let (kept_show, _) = raw_request(
            &mut stream,
            ADMIN_PROTOCOL_VERSION,
            AdminRequestBody::NodeShow {
                peer: ACTIVE_B.to_owned(),
            },
        );
        assert_eq!(
            kept_show.body,
            AdminResponseBody::NodeShow {
                node: NodeDetailView {
                    node_id: ACTIVE_B.to_owned(),
                    name: "node-22222222".to_owned(),
                    alias: None,
                    state: NodeConnectionState::Unavailable,
                    offline_reason: None,
                },
            }
        );

        unlink.join().expect("unlink thread");
        drop(stream);
        serve.join().expect("server thread");
    });
}

#[test]
fn node_offline_reason_variants_roundtrip_on_the_wire() {
    for reason in [
        NodeOfflineReason::Stopped,
        NodeOfflineReason::PassiveOnly,
        NodeOfflineReason::NoActiveGrant,
        NodeOfflineReason::MissingAddress,
        NodeOfflineReason::MissingCredential,
        NodeOfflineReason::DialFailed,
        NodeOfflineReason::HandshakeFailed,
        NodeOfflineReason::CredentialRejected,
        NodeOfflineReason::ProtocolIncompatible,
        NodeOfflineReason::HeartbeatExpired,
        NodeOfflineReason::SessionClosed,
    ] {
        let response = AdminResponse {
            protocol: ADMIN_PROTOCOL_VERSION,
            body: AdminResponseBody::NodeList {
                nodes: vec![NodeSummaryView {
                    node_id: ACTIVE_A.to_owned(),
                    name: "node-11111111".to_owned(),
                    alias: None,
                    state: NodeConnectionState::Offline,
                    offline_reason: Some(reason),
                }],
            },
        };
        let encoded = encode_response(&response).expect("encode");
        assert_eq!(decode_response(&encoded), Ok(response.clone()), "{reason}");
    }
}

fn expect_failure<T: std::fmt::Debug>(result: Result<T, AdminError>, expected: AdminErrorCode) {
    match result {
        Err(AdminError::ServerError { code, message }) => {
            assert_eq!(code, expected);
            for sensitive in [ACTIVE_A, ACTIVE_B, SECRET_ADDRESS, SECRET_KEY, "sqlite"] {
                assert!(!message.contains(sensitive));
            }
        }
        other => panic!("expected {expected}, got {other:?}"),
    }
}

#[test]
fn alias_edits_and_peer_commands_share_one_resolution_policy() {
    use nexcab_daemon::directory_sync::{DirectorySyncCoordinator, NodeResolution};

    let temp = tempfile::tempdir().unwrap();
    let (nodes, db) = new_nodes(&temp);
    let sync = DirectorySyncCoordinator::open(&db, nodes.node_id()).unwrap();
    let connection = rusqlite::Connection::open(&db).unwrap();
    seed(&connection, ACTIVE_A, "Lab", SECRET_KEY, SECRET_ADDRESS);
    seed(&connection, ACTIVE_B, "  ", "", "");
    relation(&connection, ACTIVE_A, "outbound", "active");
    relation(&connection, ACTIVE_B, "inbound", "active");
    let endpoint = AdminEndpoint::from_path(temp.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status())
        .unwrap()
        .with_nodes(nodes);

    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().unwrap());
        let mut client = AdminClient::connect(&endpoint).unwrap();
        use AdminErrorCode::*;
        assert_eq!(client.node_show("node-22222222").unwrap().node_id, ACTIVE_B);
        assert_eq!(client.node_show(&ACTIVE_A[..63]).unwrap().name, "Lab");
        for unknown in ["111", "lab", "not-a-peer", &"A".repeat(64)] {
            expect_failure(client.node_show(unknown), NodeNotFound);
        }
        assert_eq!(
            client.node_alias_show("Lab").unwrap(),
            (ACTIVE_A.into(), None)
        );
        for invalid in ["", "127.0.0.1", "x_y", ACTIVE_B] {
            expect_failure(client.node_alias_set("Lab", invalid), InvalidNodeRequest);
        }
        client.node_alias_set("1111", "LAB").unwrap();
        assert_eq!(
            client.node_show("Lab").unwrap().alias.as_deref(),
            Some("LAB")
        );
        client.node_alias_set("Lab", "lab").unwrap();
        assert_eq!(client.node_list().unwrap()[0].alias.as_deref(), Some("lab"));
        expect_failure(client.node_alias_set(ACTIVE_B, "Lab"), AliasConflict);
        assert_eq!(
            sync.resolve_node_reference("Lab").unwrap(),
            NodeResolution::Found(ACTIVE_A.into())
        );
        client.node_alias_set("Lab", "2222").unwrap();
        assert_eq!(
            sync.resolve_node_reference("2222").unwrap(),
            NodeResolution::Ambiguous
        );
        expect_failure(client.node_alias_clear("2222"), AmbiguousNodeReference);
        expect_failure(client.node_alias_set("2222", "new"), AmbiguousNodeReference);
        expect_failure(client.unlink("2222", None), AmbiguousNodeReference);
        expect_failure(
            client.node_address_set("2222", &["127.0.0.1:3000".into()]),
            AmbiguousNodeReference,
        );
        expect_failure(
            client.tcp_mapping_set_auto("2222", "test"),
            AmbiguousNodeReference,
        );
        assert_eq!(client.node_list().unwrap().len(), 2);
        assert_eq!(
            client.node_alias_clear(ACTIVE_A).unwrap(),
            (ACTIVE_A.into(), "2222".into())
        );
        expect_failure(client.node_alias_clear(ACTIVE_A), AliasNotFound);
        assert_eq!(client.node_show("2222").unwrap().node_id, ACTIVE_B);

        // Aliases do not require a relation and never confer visibility.
        client.node_alias_set(UNKNOWN, "Lab").unwrap();
        expect_failure(client.node_show("Lab"), AmbiguousNodeReference);
        assert_eq!(client.node_alias_clear(UNKNOWN).unwrap().1, "Lab");
        client.node_alias_set("Lab", "NAS.home").unwrap();
        assert_eq!(client.unlink("nas.HOME", None).unwrap()[0].peer, ACTIVE_A);
        expect_failure(client.node_show("nas.home"), NodeNotFound);
        assert_eq!(client.node_alias_clear("nas.home").unwrap().1, "NAS.home");
        assert_eq!(
            sync.resolve_node_reference("nas.home").unwrap(),
            NodeResolution::NotFound
        );
        drop(client);
        handle.join().unwrap();
    });
}

#[test]
fn displayed_names_follow_only_the_current_outbound_projection() {
    use nexcab_daemon::directory_sync::{DirectorySyncCoordinator, NodeResolution};

    let temp = tempfile::tempdir().unwrap();
    let (nodes, db) = new_nodes(&temp);
    let sync = DirectorySyncCoordinator::open(&db, nodes.node_id()).unwrap();
    let connection = rusqlite::Connection::open(&db).unwrap();
    seed(&connection, ACTIVE_A, "Stored", "", "");
    seed(&connection, ACTIVE_B, "Projected", "", "");
    relation(&connection, ACTIVE_A, "outbound", "active");
    relation(&connection, ACTIVE_B, "inbound", "active");
    connection.execute(
        "INSERT INTO remote_directory_projections (source_node_id,node_name,version,grant_id,snapshot)
         SELECT peer,'Projected',1,grant_id,X'01' FROM relations WHERE peer = ?1",
        [ACTIVE_A],
    ).unwrap();
    let check = |expected: &str| {
        assert_eq!(nodes.node_show(ACTIVE_A).unwrap().name, expected);
        assert_eq!(nodes.node_list().unwrap()[0].name, expected);
    };
    check("Projected");
    assert_eq!(
        sync.resolve_node_reference("Projected").unwrap(),
        NodeResolution::Ambiguous
    );
    assert_eq!(
        sync.resolve_node_reference("Stored").unwrap(),
        NodeResolution::NotFound
    );
    connection
        .execute(
            "UPDATE remote_directory_projections SET node_name=?1",
            [ACTIVE_B],
        )
        .unwrap();
    assert_eq!(
        sync.resolve_node_reference(ACTIVE_B).unwrap(),
        NodeResolution::Found(ACTIVE_B.into())
    );
    connection
        .execute(
            "UPDATE remote_directory_projections SET node_name=?1",
            ["unsafe\nname"],
        )
        .unwrap();
    check("Stored");
    connection
        .execute(
            "UPDATE remote_directory_projections SET node_name='Previous', grant_id='old'",
            [],
        )
        .unwrap();
    check("Stored");
    assert_eq!(
        sync.resolve_node_reference("Previous").unwrap(),
        NodeResolution::NotFound
    );
    connection
        .execute("DELETE FROM remote_directory_projections", [])
        .unwrap();
    connection
        .execute("UPDATE peers SET name='' WHERE node_id=?1", [ACTIVE_A])
        .unwrap();
    check("node-11111111");
    assert_eq!(
        sync.resolve_node_reference("node-11111111").unwrap(),
        NodeResolution::Found(ACTIVE_A.into())
    );
}

#[test]
fn active_peers_match_exact_names_and_lowercase_id_prefixes_by_identity() {
    use AdminErrorCode::{AmbiguousNodeReference, InvalidTcpRequest, NodeNotFound};
    let temp = tempfile::tempdir().unwrap();
    let (nodes, db) = new_nodes(&temp);
    let connection = rusqlite::Connection::open(&db).unwrap();
    let first = format!("abcd{}", &ACTIVE_A[4..]);
    let second = format!("abcd{}", &ACTIVE_B[4..]);
    let distinct = "face".repeat(16);
    for (id, name) in [(&first, "Lab"), (&second, "Lab"), (&distinct, "Server")] {
        seed(&connection, id, name, "", "");
        relation(&connection, id, "outbound", "active");
    }
    let endpoint = AdminEndpoint::from_path(temp.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status())
        .unwrap()
        .with_nodes(nodes);
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().unwrap());
        let mut client = AdminClient::connect(&endpoint).unwrap();
        for reference in ["abcd", "Lab"] {
            expect_failure(client.node_show(reference), AmbiguousNodeReference);
        }
        for reference in [
            "fac",
            "FACE",
            "ABCD1",
            &distinct.to_ascii_uppercase(),
            "lab",
        ] {
            expect_failure(client.node_show(reference), NodeNotFound);
        }
        assert_eq!(client.node_show("face").unwrap().node_id, distinct);
        assert_eq!(client.node_show("abcd1").unwrap().node_id, first);
        assert_eq!(client.node_show(&second[..63]).unwrap().node_id, second);
        client.node_alias_set(&first, "abcd1").unwrap();
        assert_eq!(
            client.node_alias_show("abcd1").unwrap(),
            (first, Some("abcd1".into()))
        );

        // Bad TCP arguments take precedence over both missing and ambiguous peers.
        for reference in ["unknown", "Lab", "abcd"] {
            expect_failure(client.tcp_mapping_show(reference, ""), InvalidTcpRequest);
            expect_failure(
                client.tcp_mapping_set_auto(reference, "ec\nho"),
                InvalidTcpRequest,
            );
            expect_failure(
                client.tcp_mapping_set_port(reference, "", 80),
                InvalidTcpRequest,
            );
            for port in [0, 65_536] {
                expect_failure(
                    client.tcp_mapping_set_port(reference, "echo", port),
                    InvalidTcpRequest,
                );
            }
        }
        drop(client);
        handle.join().unwrap();
    });
}

#[test]
fn service_catalog_filters_by_grant_resolves_collisions_and_bounds_the_aggregate() {
    use nexcab_daemon::{
        directory_sync::DirectorySyncCoordinator, services::ServiceRegistry,
        storage::encode_snapshot,
    };
    use nexcab_protocol::{
        admin::CatalogQuery,
        message::{DirectoryEntry, DirectoryUpdate, EndpointType, ServiceStatus, ServiceSummary},
    };

    let temp = tempfile::tempdir().unwrap();
    let (nodes, db) = new_nodes(&temp);
    let sync = DirectorySyncCoordinator::open(&db, nodes.node_id()).unwrap();
    let connection = rusqlite::Connection::open(&db).unwrap();
    let services = temp.path().join("services");
    std::fs::create_dir(&services).unwrap();
    let (registry, _changes) = ServiceRegistry::open(&services, 1).unwrap();
    registry
        .add_group(
            "local",
            "[[entries]]\nid = \"local\"\nendpoint_type = \"http_path\"\nendpoint = \"/local\"\nupstream = \"http://127.0.0.1:9000\"\n",
        )
        .unwrap();
    let endpoint = AdminEndpoint::from_path(temp.path().join("nexcab/admin.sock"));
    let server = AdminServer::bind_with_services(&endpoint, sample_status(), Arc::new(registry))
        .unwrap()
        .with_gateway("127.0.0.1:9001".parse().unwrap())
        .with_nodes(nodes)
        .with_directory_sync(Arc::new(sync));
    let entry = |group: &str, id: &str| DirectoryEntry {
        service: ServiceSummary {
            entry_id: id.into(),
            group_id: group.into(),
            group_name: group.into(),
            name: id.into(),
            endpoint_type: EndpointType::HttpPath,
            endpoint: Some(format!("/{id}")),
        },
        status: ServiceStatus::Unknown,
        last_updated: 0,
    };
    let publish = |id: &str, entries| {
        let snapshot = encode_snapshot(&DirectoryUpdate {
            node_id: id.into(),
            node_name: "Shared".into(),
            version: 1,
            grant_id: None,
            entries,
        })
        .unwrap();
        connection.execute(
            "INSERT OR REPLACE INTO remote_directory_projections (source_node_id,node_name,version,grant_id,snapshot)
             SELECT peer,'Shared',1,grant_id,?2 FROM relations WHERE peer = ?1",
            rusqlite::params![id, snapshot],
        ).unwrap();
    };
    for id in [ACTIVE_A, ACTIVE_B] {
        seed(&connection, id, "Stored", SECRET_KEY, SECRET_ADDRESS);
        relation(&connection, id, "outbound", "active");
        publish(
            id,
            vec![
                entry("tools", "web"),
                entry("other", "tools"),
                entry("tools", "api"),
            ],
        );
    }
    thread::scope(|scope| {
        let worker = scope.spawn(|| server.serve_one().unwrap());
        let mut client = AdminClient::connect(&endpoint).unwrap();
        client.node_alias_set(UNKNOWN, "11111111").unwrap();
        client.node_alias_set(ACTIVE_B, "Box").unwrap();
        let all = client.service_catalog(CatalogQuery::All).unwrap();
        assert_eq!(all.remote.len(), 2);
        let [first, second] = &all.remote[..] else {
            unreachable!()
        };
        assert_eq!(first.reference.as_deref(), Some("Box"));
        assert_eq!(second.reference.as_deref(), Some("111111111"));
        assert!(first.cached && second.cached);
        assert_eq!(second.groups[0].group_id, "other");
        assert_eq!(second.groups[1].entries[0].entry_id, "api");
        let target = |name: &str, group_only| CatalogQuery::Target {
            peer: "box".into(),
            target: name.into(),
            group_only,
        };
        let one = client.service_catalog(target("tools", false)).unwrap();
        assert_eq!(one.remote[0].groups, [first.groups[0].clone()]);
        let group = client.service_catalog(target("tools", true)).unwrap();
        assert_eq!(group.remote[0].groups, [first.groups[1].clone()]);
        let exact_entry = |entry_id: &str| CatalogQuery::Entry {
            peer: "box".into(),
            entry_id: entry_id.into(),
        };
        let exact = client.service_catalog(exact_entry("tools")).unwrap();
        assert_eq!(exact.remote, one.remote);
        assert!(client.service_catalog(target("other", false)).is_ok());
        expect_failure(
            client.service_catalog(exact_entry("other")),
            AdminErrorCode::ServiceNotFound,
        );
        expect_failure(
            client.service_catalog(target("missing", false)),
            AdminErrorCode::ServiceNotFound,
        );
        expect_failure(
            client.service_catalog(CatalogQuery::Node {
                peer: "Shared".into(),
            }),
            AdminErrorCode::AmbiguousNodeReference,
        );

        // A longer alias or display name must not hide a routable endpoint.
        let mut long = entry("tools", "long");
        long.service.endpoint = Some(format!("/{}", "a".repeat(4081)));
        publish(ACTIVE_B, vec![long]);
        client.node_alias_set(ACTIVE_B, "long-name").unwrap();
        let near_limit = client
            .service_catalog(CatalogQuery::Node {
                peer: ACTIVE_B.into(),
            })
            .unwrap();
        assert_eq!(
            near_limit.remote[0].reference.as_deref(),
            Some(&ACTIVE_B[..4])
        );
        client.node_alias_set(ACTIVE_B, "Box").unwrap();

        // Each directory fits by itself. Their complete response exceeds 64 KiB.
        for id in [ACTIVE_A, ACTIVE_B] {
            publish(
                id,
                (0..160)
                    .map(|i| {
                        let mut item = entry("tools", &format!("e{i:03}"));
                        item.service.name = "x".repeat(160);
                        item
                    })
                    .collect(),
            );
            assert!(
                client
                    .service_catalog(CatalogQuery::Node { peer: id.into() })
                    .is_ok()
            );
        }
        expect_failure(
            client.service_catalog(CatalogQuery::All),
            AdminErrorCode::ResponseTooLarge,
        );
        client.ping().unwrap();
        assert_eq!(
            client
                .service_catalog(target("e010", false))
                .unwrap()
                .remote[0]
                .groups[0]
                .entries
                .len(),
            1
        );

        // A new grant must not inherit even an otherwise valid old projection.
        connection
            .execute("UPDATE relations SET grant_id='new-grant'", [])
            .unwrap();
        assert!(
            client
                .service_catalog(CatalogQuery::All)
                .unwrap()
                .remote
                .is_empty()
        );
        let empty = client
            .service_catalog(CatalogQuery::Node { peer: "Box".into() })
            .unwrap();
        assert!(empty.remote[0].groups.is_empty());
        assert!(!empty.remote[0].cached);

        connection.execute("DROP TABLE relations", []).unwrap();
        expect_failure(
            client.service_catalog(CatalogQuery::All),
            AdminErrorCode::Internal,
        );
        let local = client.service_catalog(CatalogQuery::Local).unwrap();
        assert_eq!(local.local, all.local);
        assert_eq!(local.snapshot_version, all.snapshot_version);
        assert_eq!(local.gateway, all.gateway);
        assert!(local.remote.is_empty());
        drop(client);
        worker.join().unwrap();
    });
}
