#![cfg(unix)]

//! Unix integration tests for service commands over the local admin IPC.

use std::fs;
use std::io::Write;
use std::sync::Arc;
use std::thread;

use nexcab_client::{AdminClient, AdminError};
use nexcab_daemon::admin::{AdminServer, OVERSIZED_ERROR_FALLBACK_MESSAGE};
use nexcab_daemon::directory_sync::DirectorySyncCoordinator;
use nexcab_daemon::services::{RouteChangeConsumer, ServiceRegistry};
use nexcab_platform::{AdminEndpoint, IpcStream};
use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminErrorCode, AdminProtocolVersion, AdminRequest, AdminRequestBody,
    AdminResponseBody, DaemonStatus, NotificationStatus, ServiceEndpointType, ServiceVisibility,
    decode_response, encode_request,
};
use nexcab_protocol::frame::{read_frame, write_frame};
use rusqlite::Connection;

const WEB: &str = r#"
name = "Web"
visibility = "shared"
[[entries]]
id = "api"
name = "Web API"
endpoint_type = "http_path"
endpoint = "/web/"
upstream = "http://127.0.0.1:8080/v1/"
visibility = "local"
"#;

const WEB_UPDATED: &str = r#"
name = "Web 2"
visibility = "shared"
[[entries]]
id = "api"
name = "Web API 2"
endpoint_type = "http_path"
endpoint = "/web2/"
upstream = "http://127.0.0.1:8081/"
"#;

const CONFLICT: &str = r#"
[[entries]]
id = "conflict"
endpoint_type = "http_path"
endpoint = "/web/models"
upstream = "127.0.0.1:9090"
"#;

const CONFLICT_UPDATED: &str = r#"
[[entries]]
id = "conflict"
endpoint_type = "http_path"
endpoint = "/other/models"
upstream = "127.0.0.1:9090"
"#;

const OTHER: &str = r#"
name = "Other"
[[entries]]
id = "other"
endpoint_type = "http_path"
endpoint = "/other/"
upstream = "127.0.0.1:9091"
"#;

fn oversized_group_toml() -> String {
    let mut content = "name = \"Web\"\nvisibility = \"shared\"\n".to_owned();
    for index in 0..180 {
        let id = format!("{}{index}", "a".repeat(200));
        content.push_str(&format!(
            "[[entries]]\nid = \"{id}\"\nendpoint_type = \"http_path\"\nendpoint = \"/0/{index}\"\nupstream = \"http://127.0.0.1:8080/\"\n"
        ));
    }
    content
}

fn sample_status() -> DaemonStatus {
    DaemonStatus {
        software_version: "0.1.0".to_owned(),
        node_id: "a".repeat(64),
        schema_version: 2,
    }
}

fn temporary_registry(
    capacity: usize,
) -> (tempfile::TempDir, Arc<ServiceRegistry>, RouteChangeConsumer) {
    let temp = tempfile::tempdir().expect("temp directory");
    let services_dir = temp.path().join("services");
    fs::create_dir(&services_dir).expect("create services directory");
    let (registry, receiver) =
        ServiceRegistry::open(&services_dir, capacity).expect("open service registry");
    (temp, Arc::new(registry), receiver)
}

fn roundtrip<F>(registry: Arc<ServiceRegistry>, test: F)
where
    F: FnOnce(&AdminEndpoint) -> usize,
{
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind_with_services(&endpoint, sample_status(), registry)
        .expect("bind admin server");
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve one connection"));
        let expected = test(&endpoint);
        let served = handle.join().expect("server thread panicked");
        assert_eq!(served, expected);
    });
}

fn server_error(error: AdminError) -> (AdminErrorCode, String) {
    match error {
        AdminError::ServerError { code, message } => (code, message),
        other => panic!("expected server error, got {other:?}"),
    }
}

#[test]
fn service_commands_crud_queries_and_errors_over_admin_connection() {
    let (_temp, registry, _receiver) = temporary_registry(16);
    roundtrip(Arc::clone(&registry), |endpoint| {
        let mut client = AdminClient::connect(endpoint).expect("connect admin client");
        let mut requests = 0usize;

        let empty = client.service_list().expect("initial list");
        requests += 1;
        assert_eq!(empty.snapshot_version, 0);
        assert!(empty.groups.is_empty());

        let added = client.service_add("web", WEB).expect("add web");
        requests += 1;
        assert_eq!(added.snapshot_version, 1);
        assert_eq!(added.notification, NotificationStatus::Enqueued);

        let listed = client.service_list().expect("list after add");
        requests += 1;
        assert_eq!(listed.snapshot_version, 1);
        assert_eq!(listed.groups.len(), 1);
        let group = &listed.groups[0];
        assert_eq!(group.group_id, "web");
        assert_eq!(group.name, "Web");
        assert_eq!(group.visibility, ServiceVisibility::Shared);
        assert!(group.enabled);
        let entry = &group.entries[0];
        assert_eq!(entry.entry_id, "api");
        assert_eq!(entry.endpoint_type, ServiceEndpointType::HttpPath);
        assert_eq!(entry.endpoint.as_deref(), Some("/web/"));
        assert_eq!(entry.upstream, "http://127.0.0.1:8080/v1/");
        assert_eq!(entry.visibility, ServiceVisibility::Local);
        assert!(!entry.auth);

        let shown = client.service_show("web").expect("show web");
        requests += 1;
        assert_eq!(shown.snapshot_version, 1);
        assert_eq!(shown.group, listed.groups[0]);

        let loose = registry.services_dir().join("loose.toml");
        fs::write(&loose, WEB_UPDATED).expect("external file");
        let (code, message) = server_error(
            client
                .service_add("loose", OTHER)
                .expect_err("unloaded file"),
        );
        assert_eq!(
            fs::read_to_string(&loose).expect("preserved file"),
            WEB_UPDATED
        );
        fs::remove_file(loose).expect("remove external fixture");
        requests += 1;
        assert_eq!(code, AdminErrorCode::ServiceExists);
        assert!(message.contains("already exists"));

        let (code, _) = server_error(
            client
                .service_add("broken", "entries = [")
                .expect_err("invalid toml"),
        );
        requests += 1;
        assert_eq!(code, AdminErrorCode::InvalidService);

        let (code, _) = server_error(
            client
                .service_add("conflict", CONFLICT)
                .expect_err("endpoint conflict"),
        );
        requests += 1;
        assert_eq!(code, AdminErrorCode::ServiceConflict);
        assert_eq!(
            client
                .service_list()
                .expect("list after failures")
                .groups
                .len(),
            1
        );
        requests += 1;

        let updated = client.service_add("web", WEB_UPDATED).expect("replace web");
        requests += 1;
        assert_eq!(updated.snapshot_version, 2);
        assert_eq!(updated.notification, NotificationStatus::Enqueued);
        let shown = client.service_show("web").expect("show updated");
        requests += 1;
        assert_eq!(shown.snapshot_version, 2);
        assert_eq!(shown.group.name, "Web 2");
        assert_eq!(shown.group.entries[0].endpoint.as_deref(), Some("/web2/"));

        let other = client.service_add("other", OTHER).expect("add other");
        requests += 1;
        assert_eq!(other.snapshot_version, 3);
        let (code, _) = server_error(
            client
                .service_update("web", CONFLICT_UPDATED)
                .expect_err("conflict"),
        );
        requests += 1;
        assert_eq!(code, AdminErrorCode::ServiceConflict);
        let unchanged = client.service_show("web").expect("show after conflict");
        requests += 1;
        assert_eq!(unchanged.snapshot_version, 3);
        assert_eq!(unchanged.group.name, "Web 2");

        let disabled = client.service_disable("web").expect("disable web");
        requests += 1;
        assert_eq!(disabled.snapshot_version, 4);
        let shown = client.service_show("web").expect("show disabled");
        requests += 1;
        assert!(!shown.group.enabled);

        let enabled = client.service_enable("web").expect("enable web");
        requests += 1;
        assert_eq!(enabled.snapshot_version, 5);
        assert!(
            client
                .service_show("web")
                .expect("show enabled")
                .group
                .enabled
        );
        requests += 1;

        let (code, _) = server_error(client.service_remove("missing").expect_err("missing"));
        requests += 1;
        assert_eq!(code, AdminErrorCode::ServiceNotFound);
        let (code, _) = server_error(client.service_show("missing").expect_err("missing show"));
        requests += 1;
        assert_eq!(code, AdminErrorCode::ServiceNotFound);

        let removed = client.service_remove("web").expect("remove web");
        requests += 1;
        assert_eq!(removed.snapshot_version, 6);
        let (code, _) = server_error(client.service_show("web").expect_err("removed show"));
        requests += 1;
        assert_eq!(code, AdminErrorCode::ServiceNotFound);

        // External edit applies only after explicit reload.
        fs::write(registry.services_dir().join("external.toml"), WEB)
            .expect("write external service file");
        let reloaded = client.reload().expect("reload external file");
        requests += 1;
        assert_eq!(reloaded.snapshot_version, 7);
        assert_eq!(
            client
                .service_list()
                .expect("list after reload")
                .groups
                .len(),
            2
        );
        requests += 1;

        drop(client);
        requests
    });
}

#[test]
fn baseline_protocol_service_request_succeeds_and_connection_recovers() {
    let (_temp, registry, _receiver) = temporary_registry(8);
    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind_with_services(&endpoint, sample_status(), registry)
        .expect("bind admin server");

    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve raw connection"));
        let mut stream = IpcStream::connect(&endpoint).expect("connect raw stream");

        let old_request = AdminRequest {
            protocol: AdminProtocolVersion::new(1, 0),
            body: AdminRequestBody::ServiceList,
        };
        let payload = encode_request(&old_request).expect("encode old request");
        let mut frame = Vec::new();
        write_frame(&mut frame, &payload).expect("frame old request");
        stream.write_all(&frame).expect("write old request");
        let payload = read_frame(&mut stream)
            .expect("read response")
            .expect("response present");
        let response = decode_response(&payload).expect("decode response");
        assert_eq!(response.protocol, AdminProtocolVersion::new(1, 0));
        match response.body {
            AdminResponseBody::ServiceList {
                snapshot_version,
                groups,
            } => {
                assert_eq!(snapshot_version, 0);
                assert!(groups.is_empty());
            }
            other => panic!("unexpected response: {other:?}"),
        }

        let status_request = AdminRequest {
            protocol: AdminProtocolVersion::new(1, 0),
            body: AdminRequestBody::Status,
        };
        let payload = encode_request(&status_request).expect("encode status");
        let mut frame = Vec::new();
        write_frame(&mut frame, &payload).expect("frame status");
        stream.write_all(&frame).expect("write status");
        let payload = read_frame(&mut stream)
            .expect("read status response")
            .expect("status response present");
        let response = decode_response(&payload).expect("decode status response");
        assert_eq!(response.protocol, AdminProtocolVersion::new(1, 0));
        assert!(matches!(response.body, AdminResponseBody::Status { .. }));
        drop(stream);
        assert_eq!(handle.join().expect("raw server thread"), 2);
    });

    // A subsequent normal connection still works after the rejected request.
    let (services, receiver) = {
        let services_dir = runtime.path().join("services");
        fs::create_dir(&services_dir).expect("create services dir");
        ServiceRegistry::open(&services_dir, 4).expect("open services")
    };
    let _ = receiver;
    let second_runtime = tempfile::tempdir().expect("second runtime temp dir");
    let second_endpoint =
        AdminEndpoint::from_path(second_runtime.path().join("nexcab").join("admin.sock"));
    let server =
        AdminServer::bind_with_services(&second_endpoint, sample_status(), Arc::new(services))
            .expect("bind second admin server");
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve normal connection"));
        let mut client = AdminClient::connect(&second_endpoint).expect("connect normal client");
        let listed = client
            .service_list()
            .expect("service list after old request");
        assert_eq!(listed.snapshot_version, 0);
        drop(client);
        assert_eq!(handle.join().expect("normal server thread"), 1);
    });
}

#[test]
fn current_protocol_version_includes_the_catalog() {
    assert_eq!(ADMIN_PROTOCOL_VERSION, AdminProtocolVersion::new(1, 1));
}

#[test]
fn oversized_and_unloaded_edit_errors_are_structured_over_admin() {
    let (_temp, registry, consumer) = temporary_registry(8);
    let oversized = oversized_group_toml();
    roundtrip(Arc::clone(&registry), |endpoint| {
        let mut client = AdminClient::connect(endpoint).expect("connect admin client");
        let (code, message) = server_error(
            client
                .service_add("g", &oversized)
                .expect_err("oversized group must be rejected"),
        );
        assert_eq!(code, AdminErrorCode::ResponseTooLarge);
        assert!(message.contains("exceeding the 65536-byte"));
        let listed = client
            .service_list()
            .expect("list after oversized rejection");
        assert_eq!(listed.snapshot_version, 0);
        assert!(listed.groups.is_empty());
        drop(client);
        2
    });
    assert!(!registry.services_dir().join("g.toml").exists());
    assert!(consumer.try_recv().is_none());

    roundtrip(Arc::clone(&registry), |endpoint| {
        let mut client = AdminClient::connect(endpoint).expect("connect admin client");
        let added = client.service_add("web", WEB).expect("add web");
        assert_eq!(added.snapshot_version, 1);
        let path = registry.services_dir().join("web.toml");
        let edited = WEB.replace("endpoint = \"/web/\"", "endpoint = \"/edited/\"");
        fs::write(&path, &edited).expect("external edit web file");
        let (code, message) = server_error(
            client
                .service_disable("web")
                .expect_err("unloaded edit must reject disable"),
        );
        assert_eq!(code, AdminErrorCode::ReloadRequired);
        assert!(message.contains("nexcab service reload first"));
        let shown = client
            .service_show("web")
            .expect("old snapshot still shown");
        assert_eq!(shown.snapshot_version, 1);
        assert_eq!(shown.group.entries[0].endpoint.as_deref(), Some("/web/"));
        assert_eq!(
            fs::read_to_string(&path).expect("disk edit preserved"),
            edited
        );
        let reloaded = client.reload().expect("reload external edit");
        assert_eq!(reloaded.snapshot_version, 2);
        assert_eq!(reloaded.notification, NotificationStatus::Enqueued);
        let shown = client.service_show("web").expect("edited snapshot shown");
        assert_eq!(shown.group.entries[0].endpoint.as_deref(), Some("/edited/"));
        let disabled = client.service_disable("web").expect("disable after reload");
        assert_eq!(disabled.snapshot_version, 3);
        drop(client);
        6
    });
}

#[test]
fn oversized_error_diagnostics_keep_connection_and_state_intact() {
    let temp = tempfile::tempdir().expect("temp directory");
    let services_dir = temp.path().join("services");
    fs::create_dir(&services_dir).expect("create services directory");
    fs::write(services_dir.join("g1.toml"), WEB).expect("write existing service");
    let (registry, consumer) =
        ServiceRegistry::open(&services_dir, 8).expect("open service registry");
    let registry = Arc::new(registry);
    let before_snapshot = registry.current_snapshot();
    let before_file = fs::read_to_string(services_dir.join("g1.toml")).expect("read g1");

    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind_with_services(&endpoint, sample_status(), Arc::clone(&registry))
        .expect("bind admin server");

    thread::scope(|scope| {
        let handle = scope.spawn(|| {
            server
                .serve_one()
                .expect("serve oversized-error connection")
        });
        let mut stream = IpcStream::connect(&endpoint).expect("connect raw admin stream");

        let send_request = |stream: &mut IpcStream, request: &AdminRequest| {
            let payload = encode_request(request).expect("encode request");
            let mut frame = Vec::new();
            write_frame(&mut frame, &payload).expect("frame request");
            stream.write_all(&frame).expect("write request");
            let payload = read_frame(stream)
                .expect("read response frame")
                .expect("response frame present");
            assert!(payload.len() <= 64 * 1024);
            decode_response(&payload).expect("decode response")
        };

        // Case 1: unclosed TOML string with 40000 'a' characters.
        let mut bad_toml = String::from("name = \"");
        bad_toml.push_str(&"a".repeat(40000));
        let response = send_request(
            &mut stream,
            &AdminRequest {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminRequestBody::ServiceAdd {
                    group_id: "bad".to_owned(),
                    toml: bad_toml,
                },
            },
        );
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        match response.body {
            AdminResponseBody::Error { code, message } => {
                assert_eq!(code, AdminErrorCode::InvalidService);
                assert_eq!(message, OVERSIZED_ERROR_FALLBACK_MESSAGE);
            }
            other => panic!("unexpected bad add response: {other:?}"),
        }

        // Case 2: show id containing 35000 double quotes (debug escaping
        // would otherwise exceed the frame).
        let huge_group_id = "\"".repeat(35000);
        let response = send_request(
            &mut stream,
            &AdminRequest {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminRequestBody::ServiceShow {
                    group_id: huge_group_id,
                },
            },
        );
        assert_eq!(response.protocol, ADMIN_PROTOCOL_VERSION);
        match response.body {
            AdminResponseBody::Error { code, message } => {
                assert_eq!(code, AdminErrorCode::ServiceNotFound);
                assert_eq!(message, OVERSIZED_ERROR_FALLBACK_MESSAGE);
            }
            other => panic!("unexpected huge show response: {other:?}"),
        }

        // Other error outlets share the same bounded encoder and preserve
        // short diagnostic messages.
        let mut raw_frame = Vec::new();
        write_frame(&mut raw_frame, b"nope").expect("frame malformed request");
        stream
            .write_all(&raw_frame)
            .expect("write malformed request");
        let payload = read_frame(&mut stream)
            .expect("read malformed response")
            .expect("malformed response present");
        let response = decode_response(&payload).expect("decode malformed response");
        match response.body {
            AdminResponseBody::Error { code, message } => {
                assert_eq!(code, AdminErrorCode::UnsupportedRequest);
                assert!(message.contains("invalid management request"));
                assert_ne!(message, OVERSIZED_ERROR_FALLBACK_MESSAGE);
            }
            other => panic!("unexpected malformed response: {other:?}"),
        }

        let response = send_request(
            &mut stream,
            &AdminRequest {
                protocol: AdminProtocolVersion::new(2, 0),
                body: AdminRequestBody::Status,
            },
        );
        match response.body {
            AdminResponseBody::Error { code, message } => {
                assert_eq!(code, AdminErrorCode::IncompatibleVersion);
                assert!(message.contains(&format!("daemon {ADMIN_PROTOCOL_VERSION}")));
            }
            other => panic!("unexpected incompatible response: {other:?}"),
        }

        // Same connection remains usable for normal queries and status.
        let response = send_request(
            &mut stream,
            &AdminRequest {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminRequestBody::ServiceList,
            },
        );
        match response.body {
            AdminResponseBody::ServiceList {
                snapshot_version,
                groups,
            } => {
                assert_eq!(snapshot_version, 0);
                assert_eq!(groups.len(), 1);
                assert_eq!(groups[0].group_id, "g1");
            }
            other => panic!("unexpected list response: {other:?}"),
        }

        let response = send_request(
            &mut stream,
            &AdminRequest {
                protocol: ADMIN_PROTOCOL_VERSION,
                body: AdminRequestBody::Status,
            },
        );
        assert!(matches!(response.body, AdminResponseBody::Status { .. }));

        drop(stream);
        assert_eq!(handle.join().expect("server thread"), 6);
    });

    let after_snapshot = registry.current_snapshot();
    assert!(Arc::ptr_eq(&before_snapshot, &after_snapshot));
    assert_eq!(after_snapshot.version(), 0);
    assert!(after_snapshot.group("g1").is_some());
    assert!(consumer.try_recv().is_none());
    assert_eq!(
        fs::read_to_string(services_dir.join("g1.toml")).expect("read g1 after"),
        before_file
    );
    let names: Vec<String> = fs::read_dir(&services_dir)
        .expect("read services dir")
        .map(|entry| {
            entry
                .expect("entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    assert_eq!(names, vec!["g1.toml".to_owned()]);
}

#[test]
fn publication_failure_returns_structured_error_then_recovers_on_retry() {
    let (temp, registry, _receiver) = temporary_registry(16);
    let db_path = temp.path().join("sync.sqlite");
    let node_id = "a".repeat(64);
    nexcab_daemon::storage::create_database(&db_path, &node_id)
        .expect("create complete v1 database");
    let coordinator =
        Arc::new(DirectorySyncCoordinator::open(&db_path, &node_id).expect("open coordinator"));
    coordinator
        .publish_at_startup("node-a", &registry.current_snapshot())
        .expect("startup publication");
    assert_eq!(
        coordinator
            .local_publication()
            .expect("pub")
            .unwrap()
            .version,
        1
    );

    // Inject a publication write failure while the local service registry is
    // still healthy.
    Connection::open(&db_path)
        .expect("open db")
        .execute_batch(
            "CREATE TRIGGER fail_publication BEFORE INSERT ON local_directory_publications \
             BEGIN SELECT RAISE(ABORT, 'injected publication failure'); END;",
        )
        .expect("create failure trigger");

    let runtime = tempfile::tempdir().expect("runtime temp dir");
    let endpoint = AdminEndpoint::from_path(runtime.path().join("nexcab").join("admin.sock"));
    let server = AdminServer::bind_with_services(&endpoint, sample_status(), Arc::clone(&registry))
        .expect("bind admin server")
        .with_directory_sync(Arc::clone(&coordinator));
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one().expect("serve one connection"));
        let mut client = AdminClient::connect(&endpoint).expect("connect admin client");

        // The service TOML is committed locally, but the response must not
        // claim full success when the remote directory publication failed.
        let (code, message) = server_error(
            client
                .service_add("web", WEB_UPDATED)
                .expect_err("must fail"),
        );
        assert_eq!(code, AdminErrorCode::PublicationFailed);
        assert!(
            message.contains("committed") && message.contains("publication failed"),
            "unexpected message: {message}"
        );
        assert!(registry.current_snapshot().group("web").is_some());
        assert_eq!(registry.current_snapshot().version(), 1);
        assert!(!coordinator.publication_available());
        let persisted = coordinator.local_publication().expect("pub").unwrap();
        assert_eq!(
            persisted.version, 1,
            "failed write must not advance version"
        );
        assert!(persisted.snapshot.entries.is_empty());

        // Remove the failure: a retry through reload succeeds, publishes a new
        // version and reports the normal ServiceChanged response.
        Connection::open(&db_path)
            .expect("open db")
            .execute_batch("DROP TRIGGER fail_publication;")
            .expect("drop failure trigger");
        let changed = client.reload().expect("reload recovers publication");
        assert!(changed.snapshot_version >= 1);
        assert!(coordinator.publication_available());
        let recovered = coordinator.local_publication().expect("pub").unwrap();
        assert_eq!(recovered.version, 2);
        assert!(
            recovered
                .snapshot
                .entries
                .iter()
                .any(|entry| entry.service.group_id == "web"),
            "recovered publication must contain the committed service group"
        );

        // A no-change reload afterwards keeps the recovered publication version.
        let _unchanged = client.reload().expect("no-change reload");
        assert_eq!(
            coordinator
                .local_publication()
                .expect("pub")
                .unwrap()
                .version,
            2
        );

        drop(client);
        let served = handle.join().expect("server thread panicked");
        assert_eq!(served, 3);
    });
}
