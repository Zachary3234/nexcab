//! Admin IPC integration tests for per-peer dial address maintenance
//! (protocol 1.4): minor gating, enrollment preservation, restart persistence,
//! invalid input rollback, storage failure rollback and fixed safe errors.

#![cfg(unix)]

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::thread;

use nexcab_client::{AdminClient, AdminError};
use nexcab_daemon::admin::{AdminMeasuredResponse, AdminMeasurementOverride, AdminServer};
use nexcab_daemon::enrollment::{EnrollmentError, EnrollmentStore};
use nexcab_daemon::identity::Identity;
use nexcab_daemon::node::NodeManager;
use nexcab_daemon::peer::{PeerDirectory, StorePeerDirectory};
use nexcab_platform::{AdminEndpoint, IpcStream};
use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminErrorCode, AdminProtocolVersion, AdminRequest, AdminRequestBody,
    AdminResponse, AdminResponseBody, DaemonStatus, NodeAddressSource, NodeAddressView,
    decode_response, encode_request, encode_response,
};
use nexcab_protocol::frame::{read_frame, write_frame};

const ACTIVE_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const REVOKED: &str = "3333333333333333333333333333333333333333333333333333333333333333";
const PENDING: &str = "4444444444444444444444444444444444444444444444444444444444444444";
const UNKNOWN: &str = "9999999999999999999999999999999999999999999999999999999999999999";

const SECRET_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5SECRETPUBLICKEY";
const SECRET_ADDRESS: &str = "192.168.1.10:5022";
const SECRET_PIN: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
const APPLICANT_ADDRESS: &str = "10.0.0.9:5022";
const CONFIGURED_ADDRESS: &str = "127.0.0.1:4100";
const WRITE_FAILURE_MARKER: &str = "simulated address write failure marker";

fn sample_status() -> DaemonStatus {
    DaemonStatus {
        software_version: nexcab_platform::SOFTWARE_VERSION.to_owned(),
        node_id: "a".repeat(64),
        schema_version: 1,
    }
}

fn new_nodes(
    temp: &tempfile::TempDir,
    configured: BTreeMap<String, Vec<SocketAddr>>,
) -> (Arc<NodeManager>, PathBuf, PathBuf) {
    let home = temp.path().join("home");
    std::fs::create_dir_all(&home).expect("home");
    let identity = Identity::load_or_create(&home.join("identity")).expect("identity");
    let db = home.join("data").join("nexcab.sqlite");
    std::fs::create_dir_all(db.parent().expect("data dir")).expect("data dir");
    nexcab_daemon::storage::create_database(&db, identity.node_id())
        .expect("create complete v1 database");
    let store = Arc::new(Mutex::new(
        EnrollmentStore::open(&db).expect("enrollment store"),
    ));
    let nodes = Arc::new(
        NodeManager::new(store, &identity)
            .expect("node manager")
            .with_configured_peers(configured),
    );
    (nodes, db, home)
}

fn open_nodes(
    db: &Path,
    home: &Path,
    configured: BTreeMap<String, Vec<SocketAddr>>,
) -> Arc<NodeManager> {
    let identity = Identity::load_or_create(&home.join("identity")).expect("identity");
    let store = Arc::new(Mutex::new(
        EnrollmentStore::open(db).expect("reopen enrollment store"),
    ));
    Arc::new(
        NodeManager::new(store, &identity)
            .expect("node manager")
            .with_configured_peers(configured),
    )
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

fn seed_applicant_operation(connection: &rusqlite::Connection, local_node: &str, issuer: &str) {
    let metadata = format!(
        "issuer={issuer}\nissuer_key=\naddress={APPLICANT_ADDRESS}\npin={SECRET_PIN}\nmode=mutual\ntoken_digest=digest\nphase=prepared"
    );
    connection
        .execute(
            "INSERT INTO enrollment_operations \
             (id, applicant, applicant_key, state, mode, grants, result, created_at, updated_at) \
             VALUES ('op-applicant', ?1, 'applicant-key', 'committed', 'mutual', '[]', ?2, 1, 1)",
            rusqlite::params![local_node, metadata],
        )
        .expect("insert applicant operation");
}

/// Captures all enrollment and relation rows so tests can prove address edits
/// never rewrite enrollment, grant or peer key information.
fn enrollment_snapshot(db: &Path) -> Vec<String> {
    let connection = rusqlite::Connection::open(db).expect("snapshot connection");
    let mut snapshot = Vec::new();
    let queries = [
        "SELECT node_id, key, name, addresses FROM peers ORDER BY node_id",
        "SELECT peer, direction, state, epoch, grant_id, operation_id FROM relations ORDER BY peer, direction",
        "SELECT id, applicant, applicant_key, state, mode, grants, result, created_at, updated_at FROM enrollment_operations ORDER BY id",
        "SELECT nonce_hash, mode, expires_at, state, applicant, operation_id FROM invites ORDER BY nonce_hash",
        "SELECT grant_id, caller, owner, operation_id, state FROM grant_tombstones ORDER BY grant_id",
    ];
    for sql in queries {
        let mut statement = connection.prepare(sql).expect("prepare snapshot query");
        let column_count = statement.column_count();
        let rows = statement
            .query_map([], |row| {
                let mut values = Vec::new();
                for index in 0..column_count {
                    let value: rusqlite::types::Value = row.get(index)?;
                    values.push(format!("{value:?}"));
                }
                Ok(values.join("|"))
            })
            .expect("query snapshot")
            .collect::<Result<Vec<_>, _>>()
            .expect("collect snapshot");
        snapshot.extend(rows);
    }
    snapshot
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

fn address_view(peer: &str, source: NodeAddressSource, addresses: &[&str]) -> NodeAddressView {
    NodeAddressView {
        node_id: peer.to_owned(),
        source,
        addresses: addresses.iter().map(|value| (*value).to_owned()).collect(),
    }
}

#[test]
fn address_requests_are_baseline_and_future_minor_clamps() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (nodes, db, _home) = new_nodes(&temp, BTreeMap::new());
    {
        let connection = rusqlite::Connection::open(&db).expect("seed connection");
        seed(&connection, ACTIVE_A, "alpha", SECRET_KEY, SECRET_ADDRESS);
        relation(&connection, ACTIVE_A, "inbound", "active");
    }
    let runtime = tempfile::tempdir().expect("runtime");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status())
        .expect("bind")
        .with_nodes(Arc::clone(&nodes));
    let v13 = AdminProtocolVersion::new(1, 3);

    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve one connection"));
        let mut stream = IpcStream::connect(&endpoint).expect("connect raw stream");

        for body in [
            AdminRequestBody::NodeAddressList {
                peer: ACTIVE_A.to_owned(),
            },
            AdminRequestBody::NodeAddressSet {
                peer: ACTIVE_A.to_owned(),
                addresses: vec!["127.0.0.1:5023".to_owned()],
            },
            AdminRequestBody::NodeAddressClear {
                peer: ACTIVE_A.to_owned(),
            },
        ] {
            let (response, _payload) = raw_request(&mut stream, v13, body);
            assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
            assert!(
                matches!(
                    response.body,
                    AdminResponseBody::NodeAddressList { .. }
                        | AdminResponseBody::NodeAddressSet { .. }
                        | AdminResponseBody::NodeAddressClear { .. }
                ),
                "unexpected response: {response:?}"
            );
        }

        // Future-minor requests stay usable on the same connection.
        let (response, _) = raw_request(&mut stream, v13, AdminRequestBody::NodeList);
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        match response.body {
            AdminResponseBody::NodeList { nodes } => assert_eq!(nodes.len(), 1),
            other => panic!("unexpected node list response: {other:?}"),
        }

        // A 1.4 client reads the recorded address list.
        let (response, _) = raw_request(
            &mut stream,
            ADMIN_PROTOCOL_VERSION,
            AdminRequestBody::NodeAddressList {
                peer: ACTIVE_A.to_owned(),
            },
        );
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        assert_eq!(
            response.body,
            AdminResponseBody::NodeAddressList {
                node: address_view(ACTIVE_A, NodeAddressSource::Default, &[SECRET_ADDRESS]),
            }
        );

        drop(stream);
        let served = handle.join().expect("server thread");
        assert_eq!(served, 5);
    });
}

#[test]
fn list_set_clear_preserve_enrollment_and_survive_restart() {
    let temp = tempfile::tempdir().expect("tempdir");
    let mut configured = BTreeMap::new();
    configured.insert(
        ACTIVE_A.to_owned(),
        vec![CONFIGURED_ADDRESS.parse::<SocketAddr>().expect("addr")],
    );
    let (nodes, db, home) = new_nodes(&temp, configured.clone());
    let local_node = nodes.node_id().to_owned();
    {
        let connection = rusqlite::Connection::open(&db).expect("seed connection");
        seed(
            &connection,
            ACTIVE_A,
            "alpha-node",
            SECRET_KEY,
            SECRET_ADDRESS,
        );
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
        relation(&connection, REVOKED, "outbound", "revoked");
        relation(&connection, PENDING, "outbound", "pending");
        seed_applicant_operation(&connection, &local_node, ACTIVE_A);
    }
    let baseline = enrollment_snapshot(&db);

    let runtime = tempfile::tempdir().expect("runtime");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status())
        .expect("bind")
        .with_nodes(Arc::clone(&nodes));

    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve"));
        let mut client = AdminClient::connect(&endpoint).expect("connect");

        // Default list: configured address first, then recorded enrollment
        // addresses in deterministic order.
        assert_eq!(
            client.node_address_list(ACTIVE_A).expect("list"),
            address_view(
                ACTIVE_A,
                NodeAddressSource::Default,
                &[CONFIGURED_ADDRESS, SECRET_ADDRESS, APPLICANT_ADDRESS],
            )
        );

        // Setting an override canonicalizes and deduplicates while preserving
        // input order; enrollment rows stay byte-identical.
        assert_eq!(
            client
                .node_address_set(
                    ACTIVE_A,
                    &[
                        "127.0.0.1:5023".to_owned(),
                        "[::1]:5024".to_owned(),
                        "127.0.0.1:5023".to_owned(),
                    ],
                )
                .expect("set"),
            address_view(
                ACTIVE_A,
                NodeAddressSource::Override,
                &["127.0.0.1:5023", "[::1]:5024"],
            )
        );
        assert_eq!(
            client.node_address_list(ACTIVE_A).expect("list after set"),
            address_view(
                ACTIVE_A,
                NodeAddressSource::Override,
                &["127.0.0.1:5023", "[::1]:5024"],
            )
        );
        assert_eq!(enrollment_snapshot(&db), baseline);

        // Invalid and unroutable inputs are rejected without changing state.
        for invalid in [
            vec![],
            vec!["not-an-address".to_owned()],
            vec!["127.0.0.1".to_owned()],
            vec!["127.0.0.1:0".to_owned()],
            vec!["0.0.0.0:5023".to_owned()],
            vec!["[::]:5023".to_owned()],
            vec!["example.invalid:5023".to_owned()],
            vec!["127.0.0.1:5023 ".to_owned()],
            (0..17)
                .map(|index| format!("127.0.0.1:{}", 6000 + index))
                .collect(),
            vec!["1".repeat(65)],
        ] {
            match client.node_address_set(ACTIVE_A, &invalid) {
                Err(AdminError::ServerError { code, message }) => {
                    assert_eq!(code, AdminErrorCode::InvalidNodeRequest, "{invalid:?}");
                    assert_eq!(message, "invalid node request", "{invalid:?}");
                }
                other => panic!("unexpected set outcome for {invalid:?}: {other:?}"),
            }
            assert_eq!(
                client
                    .node_address_list(ACTIVE_A)
                    .expect("list after invalid"),
                address_view(
                    ACTIVE_A,
                    NodeAddressSource::Override,
                    &["127.0.0.1:5023", "[::1]:5024"],
                ),
                "invalid input {invalid:?} must keep the old address list"
            );
        }
        assert_eq!(enrollment_snapshot(&db), baseline);

        // Malformed peer ids and peers without an active relation are refused.
        match client.node_address_list("not-a-node-id") {
            Err(AdminError::ServerError { code, message }) => {
                assert_eq!(code, AdminErrorCode::InvalidNodeRequest);
                assert_eq!(message, "invalid node request");
            }
            other => panic!("unexpected malformed peer outcome: {other:?}"),
        }
        for peer in [REVOKED, PENDING, UNKNOWN] {
            for outcome in [
                client.node_address_list(peer),
                client.node_address_set(peer, &["127.0.0.1:5023".to_owned()]),
                client.node_address_clear(peer),
            ] {
                match outcome {
                    Err(AdminError::ServerError { code, message }) => {
                        assert_eq!(code, AdminErrorCode::NodeNotFound, "peer {peer}");
                        assert_eq!(message, "no active relation for peer", "peer {peer}");
                    }
                    other => panic!("unexpected outcome for {peer}: {other:?}"),
                }
            }
        }
        assert_eq!(enrollment_snapshot(&db), baseline);

        drop(client);
        assert_eq!(
            handle.join().expect("server thread"),
            1 + 1 + 1 + 20 + 1 + 9
        );
    });
    nodes.close_store().expect("close store");
    drop(server);
    drop(nodes);

    // Restart: a fresh manager over the same database keeps the committed
    // override, active relations and enrollment records.
    let restarted = open_nodes(&db, &home, configured.clone());
    let endpoint2 = AdminEndpoint::from_path(runtime.path().join("nexcab2").join("admin.sock"));
    let server2 = AdminServer::bind(&endpoint2, sample_status())
        .expect("bind restarted")
        .with_nodes(Arc::clone(&restarted));
    thread::scope(|scope| {
        let handle = scope.spawn(|| server2.serve_one().expect("serve restarted"));
        let mut client = AdminClient::connect(&endpoint2).expect("connect restarted");
        assert_eq!(
            client
                .node_address_list(ACTIVE_A)
                .expect("list after restart"),
            address_view(
                ACTIVE_A,
                NodeAddressSource::Override,
                &["127.0.0.1:5023", "[::1]:5024"],
            )
        );
        let listed = client.node_list().expect("node list after restart");
        assert_eq!(
            listed.len(),
            1,
            "active relation list unchanged after restart"
        );
        assert_eq!(listed[0].node_id, ACTIVE_A);
        assert_eq!(listed[0].name.as_deref(), Some("alpha-node"));

        // Clearing restores recorded enrollment addresses while enrollment
        // data remains untouched.
        assert_eq!(
            client.node_address_clear(ACTIVE_A).expect("clear"),
            address_view(
                ACTIVE_A,
                NodeAddressSource::Default,
                &[CONFIGURED_ADDRESS, SECRET_ADDRESS, APPLICANT_ADDRESS],
            )
        );
        assert_eq!(
            client
                .node_address_list(ACTIVE_A)
                .expect("list after clear"),
            address_view(
                ACTIVE_A,
                NodeAddressSource::Default,
                &[CONFIGURED_ADDRESS, SECRET_ADDRESS, APPLICANT_ADDRESS],
            )
        );
        // Clearing again is idempotent and stays on the default list.
        assert_eq!(
            client.node_address_clear(ACTIVE_A).expect("clear again"),
            address_view(
                ACTIVE_A,
                NodeAddressSource::Default,
                &[CONFIGURED_ADDRESS, SECRET_ADDRESS, APPLICANT_ADDRESS],
            )
        );
        drop(client);
        assert_eq!(handle.join().expect("server thread"), 5);
    });
    assert_eq!(enrollment_snapshot(&db), baseline);
    restarted.close_store().expect("close restarted store");
}

#[test]
fn failed_address_write_keeps_memory_and_disk_old_and_returns_fixed_error() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (nodes, db, _home) = new_nodes(&temp, BTreeMap::new());
    {
        let connection = rusqlite::Connection::open(&db).expect("seed connection");
        seed(
            &connection,
            ACTIVE_A,
            "alpha-node",
            SECRET_KEY,
            SECRET_ADDRESS,
        );
        relation(&connection, ACTIVE_A, "outbound", "active");
    }
    let baseline = enrollment_snapshot(&db);
    let runtime = tempfile::tempdir().expect("runtime");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status())
        .expect("bind")
        .with_nodes(Arc::clone(&nodes));

    // Same in-memory peer directory the worker uses to resolve dial targets.
    let directory = StorePeerDirectory::new(
        nodes.store(),
        nodes.node_id().to_owned(),
        nexcab_daemon::config::NodeMode::Active,
        BTreeMap::new(),
    );

    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve"));
        let mut stream = IpcStream::connect(&endpoint).expect("raw connect");
        let (response, _) = raw_request(
            &mut stream,
            ADMIN_PROTOCOL_VERSION,
            AdminRequestBody::NodeAddressSet {
                peer: ACTIVE_A.to_owned(),
                addresses: vec!["127.0.0.1:5023".to_owned()],
            },
        );
        assert_eq!(
            response.body,
            AdminResponseBody::NodeAddressSet {
                node: address_view(ACTIVE_A, NodeAddressSource::Override, &["127.0.0.1:5023"],),
            }
        );
        assert_eq!(
            directory
                .environment(ACTIVE_A)
                .addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec!["127.0.0.1:5023".to_owned()]
        );

        // Fault connection aborts any write to the override table.
        let fault = rusqlite::Connection::open(&db).expect("fault connection");
        fault
            .busy_timeout(std::time::Duration::from_secs(5))
            .expect("busy timeout");
        fault
            .execute_batch(&format!(
                "CREATE TRIGGER fail_address_insert BEFORE INSERT ON peer_dial_addresses \
                 BEGIN SELECT RAISE(ABORT, '{WRITE_FAILURE_MARKER}'); END;\
                 CREATE TRIGGER fail_address_update BEFORE UPDATE ON peer_dial_addresses \
                 BEGIN SELECT RAISE(ABORT, '{WRITE_FAILURE_MARKER}'); END;"
            ))
            .expect("install fault triggers");

        let (response, payload) = raw_request(
            &mut stream,
            ADMIN_PROTOCOL_VERSION,
            AdminRequestBody::NodeAddressSet {
                peer: ACTIVE_A.to_owned(),
                addresses: vec!["127.0.0.1:9999".to_owned()],
            },
        );
        match response.body {
            AdminResponseBody::Error { code, message } => {
                assert_eq!(code, AdminErrorCode::Internal);
                assert_eq!(message, "node address maintenance is unavailable");
            }
            other => panic!("unexpected failed write response: {other:?}"),
        }
        let wire_text = String::from_utf8_lossy(&payload).to_string();
        assert!(!wire_text.contains(WRITE_FAILURE_MARKER));
        assert!(!wire_text.contains("peer_dial_addresses"));

        // In-memory dial view and list output keep the old override.
        assert_eq!(
            directory
                .environment(ACTIVE_A)
                .addresses
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            vec!["127.0.0.1:5023".to_owned()],
            "failed write must not update the in-memory dial addresses"
        );
        let (response, _) = raw_request(
            &mut stream,
            ADMIN_PROTOCOL_VERSION,
            AdminRequestBody::NodeAddressList {
                peer: ACTIVE_A.to_owned(),
            },
        );
        assert_eq!(
            response.body,
            AdminResponseBody::NodeAddressList {
                node: address_view(ACTIVE_A, NodeAddressSource::Override, &["127.0.0.1:5023"],),
            }
        );

        fault
            .execute_batch("DROP TRIGGER fail_address_insert; DROP TRIGGER fail_address_update;")
            .expect("drop fault triggers");

        drop(stream);
        assert_eq!(handle.join().expect("server thread"), 3);
    });

    // Disk keeps the old override after the failure and across a reopen.
    let disk = rusqlite::Connection::open(&db).expect("disk connection");
    let stored: String = disk
        .query_row(
            "SELECT addresses FROM peer_dial_addresses WHERE peer = ?1",
            rusqlite::params![ACTIVE_A],
            |row| row.get(0),
        )
        .expect("stored override");
    assert_eq!(stored, "127.0.0.1:5023");
    assert_eq!(enrollment_snapshot(&db), baseline);
}

#[test]
fn storage_failure_on_address_reads_returns_fixed_safe_error() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (nodes, db, _home) = new_nodes(&temp, BTreeMap::new());
    {
        let connection = rusqlite::Connection::open(&db).expect("seed connection");
        seed(&connection, ACTIVE_A, "alpha", SECRET_KEY, SECRET_ADDRESS);
        relation(&connection, ACTIVE_A, "inbound", "active");
        connection
            .execute("DROP TABLE peer_dial_addresses", [])
            .expect("drop override table");
    }
    let runtime = tempfile::tempdir().expect("runtime");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status())
        .expect("bind")
        .with_nodes(Arc::clone(&nodes));
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve"));
        let mut stream = IpcStream::connect(&endpoint).expect("connect raw");
        let (response, payload) = raw_request(
            &mut stream,
            ADMIN_PROTOCOL_VERSION,
            AdminRequestBody::NodeAddressList {
                peer: ACTIVE_A.to_owned(),
            },
        );
        match response.body {
            AdminResponseBody::Error { code, message } => {
                assert_eq!(code, AdminErrorCode::Internal);
                assert_eq!(message, "node address maintenance is unavailable");
            }
            other => panic!("unexpected read failure response: {other:?}"),
        }
        let wire_text = String::from_utf8_lossy(&payload);
        assert!(!wire_text.contains("no such table"));
        assert!(!wire_text.contains("peer_dial_addresses"));
        assert!(!wire_text.contains(SECRET_ADDRESS));
        drop(stream);
        assert_eq!(handle.join().expect("server thread"), 1);
    });
    let _ = encode_response(&AdminResponse {
        protocol: ADMIN_PROTOCOL_VERSION,
        body: AdminResponseBody::Pong,
    });
}

#[test]
fn clear_failure_before_commit_preserves_override_and_returns_fixed_error() {
    let temp = tempfile::tempdir().expect("tempdir");
    let (nodes, db, _home) = new_nodes(&temp, BTreeMap::new());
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
    let runtime = tempfile::tempdir().expect("runtime");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status())
        .expect("bind")
        .with_nodes(Arc::clone(&nodes));
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve"));
        let mut client = AdminClient::connect(&endpoint).expect("connect");
        client
            .node_address_set(ACTIVE_A, &["127.0.0.1:5023".to_owned()])
            .expect("seed override");

        // Make the default-view read fail while the override row still exists:
        // the recorded enrollment data is unreadable.
        let fault = rusqlite::Connection::open(&db).expect("fault connection");
        fault
            .busy_timeout(std::time::Duration::from_secs(5))
            .expect("busy timeout");
        fault
            .execute_batch("ALTER TABLE peers RENAME TO peers_bak")
            .expect("hide peers table");

        match client.node_address_clear(ACTIVE_A) {
            Err(AdminError::ServerError { code, message }) => {
                assert_eq!(code, AdminErrorCode::Internal);
                assert_eq!(message, "node address maintenance is unavailable");
                assert!(!message.contains("peers"));
            }
            other => panic!("unexpected failed clear outcome: {other:?}"),
        }
        // The committed override row must be preserved on any pre-commit read
        // failure, and the address view must remain the old override.
        let disk = rusqlite::Connection::open(&db).expect("disk connection");
        let (count, stored): (i64, String) = disk
            .query_row(
                "SELECT COUNT(*), COALESCE(MAX(addresses), '') FROM peer_dial_addresses WHERE peer = ?1",
                rusqlite::params![ACTIVE_A],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .expect("override row after failed clear");
        assert_eq!(count, 1, "failed clear must keep the override row");
        assert_eq!(stored, "127.0.0.1:5023");
        assert_eq!(
            client
                .node_address_list(ACTIVE_A)
                .expect("list after failed clear"),
            address_view(ACTIVE_A, NodeAddressSource::Override, &["127.0.0.1:5023"],)
        );

        fault
            .execute_batch("ALTER TABLE peers_bak RENAME TO peers")
            .expect("restore peers table");
        assert_eq!(
            client
                .node_address_clear(ACTIVE_A)
                .expect("clear after recovery"),
            address_view(ACTIVE_A, NodeAddressSource::Default, &[SECRET_ADDRESS])
        );
        let count: i64 = disk
            .query_row(
                "SELECT COUNT(*) FROM peer_dial_addresses WHERE peer = ?1",
                rusqlite::params![ACTIVE_A],
                |row| row.get(0),
            )
            .expect("override row after clear");
        assert_eq!(count, 0, "successful clear removes the override row");
        drop(client);
        assert_eq!(handle.join().expect("server thread"), 4);
    });
}

#[test]
fn revocation_removes_override_and_rejects_later_address_updates() {
    // Set then revoke: the override is removed in the revocation transaction
    // and later address commands report the missing active relation.
    let temp = tempfile::tempdir().expect("tempdir");
    let (nodes, db, _home) = new_nodes(&temp, BTreeMap::new());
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
    let runtime = tempfile::tempdir().expect("runtime");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status())
        .expect("bind")
        .with_nodes(Arc::clone(&nodes));
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve"));
        let mut client = AdminClient::connect(&endpoint).expect("connect");
        client
            .node_address_set(ACTIVE_A, &["127.0.0.1:5023".to_owned()])
            .expect("set override");
        let revoked = client.unlink(ACTIVE_A, None).expect("unlink");
        assert_eq!(revoked.len(), 1);
        for outcome in [
            client.node_address_list(ACTIVE_A),
            client.node_address_set(ACTIVE_A, &["127.0.0.1:9999".to_owned()]),
            client.node_address_clear(ACTIVE_A),
        ] {
            match outcome {
                Err(AdminError::ServerError { code, message }) => {
                    assert_eq!(code, AdminErrorCode::NodeNotFound);
                    assert_eq!(message, "no active relation for peer");
                }
                other => panic!("unexpected outcome after full revocation: {other:?}"),
            }
        }
        drop(client);
        assert_eq!(handle.join().expect("server thread"), 5);
    });
    let disk = rusqlite::Connection::open(&db).expect("disk connection");
    let rows: i64 = disk
        .query_row(
            "SELECT COUNT(*) FROM peer_dial_addresses WHERE peer = ?1",
            rusqlite::params![ACTIVE_A],
            |row| row.get(0),
        )
        .expect("override rows after revocation");
    assert_eq!(rows, 0, "revoking the last edge removes the local override");

    // Revoke then set: no override row may be created after the relation is
    // gone.
    let temp = tempfile::tempdir().expect("tempdir");
    let (nodes, db, _home) = new_nodes(&temp, BTreeMap::new());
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
    let runtime = tempfile::tempdir().expect("runtime");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status())
        .expect("bind")
        .with_nodes(Arc::clone(&nodes));
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve"));
        let mut client = AdminClient::connect(&endpoint).expect("connect");
        assert_eq!(client.unlink(ACTIVE_A, None).expect("unlink").len(), 1);
        match client.node_address_set(ACTIVE_A, &["127.0.0.1:5023".to_owned()]) {
            Err(AdminError::ServerError { code, message }) => {
                assert_eq!(code, AdminErrorCode::NodeNotFound);
                assert_eq!(message, "no active relation for peer");
            }
            other => panic!("unexpected set after revocation: {other:?}"),
        }
        drop(client);
        assert_eq!(handle.join().expect("server thread"), 2);
    });
    let disk = rusqlite::Connection::open(&db).expect("disk connection");
    let rows: i64 = disk
        .query_row(
            "SELECT COUNT(*) FROM peer_dial_addresses WHERE peer = ?1",
            rusqlite::params![ACTIVE_A],
            |row| row.get(0),
        )
        .expect("override rows after rejected set");
    assert_eq!(rows, 0);
}

fn seed_store_with_active_relation(db: &Path) {
    let connection = rusqlite::Connection::open(db).expect("seed connection");
    seed(
        &connection,
        ACTIVE_A,
        "alpha-node",
        SECRET_KEY,
        SECRET_ADDRESS,
    );
    relation(&connection, ACTIVE_A, "inbound", "active");
}

#[test]
fn concurrent_address_updates_and_revocation_leave_no_override_after_last_edge() {
    for iteration in 0..8 {
        let temp = tempfile::tempdir().expect("tempdir");
        let db = temp.path().join("race.sqlite");
        nexcab_daemon::storage::create_database(&db, &"a".repeat(64))
            .expect("create complete v1 database");
        seed_store_with_active_relation(&db);
        let store_set = Arc::new(Mutex::new(EnrollmentStore::open(&db).expect("set store")));
        let store_unlink = Arc::new(Mutex::new(
            EnrollmentStore::open(&db).expect("unlink store"),
        ));
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let peer = ACTIVE_A.to_owned();

        let set_handle = {
            let store = Arc::clone(&store_set);
            let barrier = Arc::clone(&barrier);
            let peer = peer.clone();
            thread::spawn(move || {
                barrier.wait();
                store.lock().expect("set store").set_peer_address_override(
                    &peer,
                    &["127.0.0.1:5023".to_owned()],
                    1,
                )
            })
        };
        let unlink_handle = {
            let store = Arc::clone(&store_unlink);
            let barrier = Arc::clone(&barrier);
            let peer = peer.clone();
            thread::spawn(move || {
                barrier.wait();
                store.lock().expect("unlink store").unlink(&peer, None, 2)
            })
        };
        let set_result = set_handle.join().expect("set thread");
        let unlink_result = unlink_handle.join().expect("unlink thread");
        assert_eq!(
            unlink_result.expect("unlink result").len(),
            1,
            "iteration {iteration}"
        );
        match set_result {
            Ok(()) | Err(EnrollmentError::NotFound) => {}
            Err(other) => panic!("iteration {iteration}: unexpected set error {other:?}"),
        }
        let mut store = EnrollmentStore::open(&db).expect("reopen store");
        assert!(
            !store.has_active_relation(&peer).expect("relation"),
            "iteration {iteration}"
        );
        assert_eq!(
            store.peer_address_override(&peer).expect("override"),
            None,
            "iteration {iteration}: last-edge revocation must remove the override"
        );
        assert!(matches!(
            store.set_peer_address_override(&peer, &["127.0.0.1:9999".to_owned()], 3),
            Err(EnrollmentError::NotFound)
        ));
        assert_eq!(store.peer_address_override(&peer).expect("override"), None);
    }

    for iteration in 0..8 {
        let temp = tempfile::tempdir().expect("tempdir");
        let db = temp.path().join("race-clear.sqlite");
        nexcab_daemon::storage::create_database(&db, &"a".repeat(64))
            .expect("create complete v1 database");
        seed_store_with_active_relation(&db);
        {
            let mut store = EnrollmentStore::open(&db).expect("seed store");
            store
                .set_peer_address_override(ACTIVE_A, &["127.0.0.1:5023".to_owned()], 1)
                .expect("seed override");
        }
        let store_clear = Arc::new(Mutex::new(EnrollmentStore::open(&db).expect("clear store")));
        let store_unlink = Arc::new(Mutex::new(
            EnrollmentStore::open(&db).expect("unlink store"),
        ));
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let peer = ACTIVE_A.to_owned();

        let clear_handle = {
            let store = Arc::clone(&store_clear);
            let barrier = Arc::clone(&barrier);
            let peer = peer.clone();
            thread::spawn(move || {
                barrier.wait();
                store
                    .lock()
                    .expect("clear store")
                    .clear_peer_address_override(&peer)
            })
        };
        let unlink_handle = {
            let store = Arc::clone(&store_unlink);
            let barrier = Arc::clone(&barrier);
            let peer = peer.clone();
            thread::spawn(move || {
                barrier.wait();
                store.lock().expect("unlink store").unlink(&peer, None, 2)
            })
        };
        let clear_result = clear_handle.join().expect("clear thread");
        let unlink_result = unlink_handle.join().expect("unlink thread");
        assert_eq!(
            unlink_result.expect("unlink result").len(),
            1,
            "iteration {iteration}"
        );
        match clear_result {
            Ok(_) | Err(EnrollmentError::NotFound) => {}
            Err(other) => panic!("iteration {iteration}: unexpected clear error {other:?}"),
        }
        let mut store = EnrollmentStore::open(&db).expect("reopen store");
        assert!(
            !store.has_active_relation(&peer).expect("relation"),
            "iteration {iteration}"
        );
        assert_eq!(
            store.peer_address_override(&peer).expect("override"),
            None,
            "iteration {iteration}: concurrent clear and revocation must not leave an override"
        );
    }
}

fn run_measured_address_request<F>(
    nodes: &Arc<NodeManager>,
    measurement: AdminMeasurementOverride,
    test: F,
) -> usize
where
    F: FnOnce(&mut AdminClient) -> usize,
{
    let runtime = tempfile::tempdir().expect("runtime");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind(&endpoint, sample_status())
        .expect("bind")
        .with_nodes(Arc::clone(nodes))
        .with_measurement_override(measurement);
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve"));
        let mut client = AdminClient::connect(&endpoint).expect("connect");
        let served = test(&mut client);
        drop(client);
        let actual = handle.join().expect("server thread");
        assert_eq!(actual, served);
        served
    })
}

#[test]
fn node_address_measurement_injection_rejects_without_commit_or_connection_loss() {
    // Read-only list overflow: structured error, no state change, connection
    // reusable.
    {
        let temp = tempfile::tempdir().expect("tempdir");
        let (nodes, db, _home) = new_nodes(&temp, BTreeMap::new());
        {
            let connection = rusqlite::Connection::open(&db).expect("seed");
            seed(&connection, ACTIVE_A, "alpha", SECRET_KEY, SECRET_ADDRESS);
            relation(&connection, ACTIVE_A, "inbound", "active");
        }
        let served = run_measured_address_request(
            &nodes,
            AdminMeasurementOverride {
                response: AdminMeasuredResponse::NodeAddressList,
                bytes: 65537,
            },
            |client| {
                match client.node_address_list(ACTIVE_A) {
                    Err(AdminError::ServerError { code, message }) => {
                        assert_eq!(code, AdminErrorCode::ResponseTooLarge);
                        assert!(message.contains("node address response exceeds"));
                    }
                    other => panic!("unexpected list outcome: {other:?}"),
                }
                let status = client.status().expect("connection stays usable");
                assert_eq!(status.software_version, nexcab_platform::SOFTWARE_VERSION);
                2
            },
        );
        assert_eq!(served, 2);
    }

    // Set overflow: rejected before commit and before refreshing the peer.
    {
        let temp = tempfile::tempdir().expect("tempdir");
        let (nodes, db, _home) = new_nodes(&temp, BTreeMap::new());
        {
            let connection = rusqlite::Connection::open(&db).expect("seed");
            seed(&connection, ACTIVE_A, "alpha", SECRET_KEY, SECRET_ADDRESS);
            relation(&connection, ACTIVE_A, "inbound", "active");
        }
        let served = run_measured_address_request(
            &nodes,
            AdminMeasurementOverride {
                response: AdminMeasuredResponse::NodeAddressSet,
                bytes: 65537,
            },
            |client| {
                let addresses = vec!["127.0.0.1:5023".to_owned()];
                match client.node_address_set(ACTIVE_A, &addresses) {
                    Err(AdminError::ServerError { code, message }) => {
                        assert_eq!(code, AdminErrorCode::ResponseTooLarge);
                        assert!(message.contains("node address response exceeds"));
                    }
                    other => panic!("unexpected set outcome: {other:?}"),
                }
                let status = client.status().expect("connection stays usable");
                assert_eq!(status.software_version, nexcab_platform::SOFTWARE_VERSION);
                2
            },
        );
        assert_eq!(served, 2);
        let mut store = EnrollmentStore::open(&db).expect("reopen");
        assert_eq!(
            store.peer_address_override(ACTIVE_A).expect("override"),
            None,
            "oversized set must not commit an override"
        );
    }

    // Clear overflow: rejected before deleting the existing override.
    {
        let temp = tempfile::tempdir().expect("tempdir");
        let (nodes, db, _home) = new_nodes(&temp, BTreeMap::new());
        {
            let connection = rusqlite::Connection::open(&db).expect("seed");
            seed(&connection, ACTIVE_A, "alpha", SECRET_KEY, SECRET_ADDRESS);
            relation(&connection, ACTIVE_A, "inbound", "active");
        }
        {
            let mut store = EnrollmentStore::open(&db).expect("seed store");
            store
                .set_peer_address_override(ACTIVE_A, &["127.0.0.1:5023".to_owned()], 1)
                .expect("seed override");
        }
        let served = run_measured_address_request(
            &nodes,
            AdminMeasurementOverride {
                response: AdminMeasuredResponse::NodeAddressClear,
                bytes: 65537,
            },
            |client| {
                match client.node_address_clear(ACTIVE_A) {
                    Err(AdminError::ServerError { code, message }) => {
                        assert_eq!(code, AdminErrorCode::ResponseTooLarge);
                        assert!(message.contains("node address response exceeds"));
                    }
                    other => panic!("unexpected clear outcome: {other:?}"),
                }
                let status = client.status().expect("connection stays usable");
                assert_eq!(status.software_version, nexcab_platform::SOFTWARE_VERSION);
                2
            },
        );
        assert_eq!(served, 2);
        let mut store = EnrollmentStore::open(&db).expect("reopen");
        assert_eq!(
            store.peer_address_override(ACTIVE_A).expect("override"),
            Some(vec!["127.0.0.1:5023".to_owned()]),
            "oversized clear must keep the committed override"
        );
    }
}
