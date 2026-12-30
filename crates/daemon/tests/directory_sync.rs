//! CAB-012 integration tests for source-isolated remote directory sync.

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use nexcab_core::{
    EndpointType as CoreEndpointType, RouteSnapshot, ServiceEntry, ServiceGroup, Upstream,
    Visibility,
};
use nexcab_daemon::directory_sync::{
    ApplyOutcome, DirectorySyncCoordinator, DirectorySyncError, PublishOutcome, SyncState,
};
use nexcab_daemon::storage::{create_database, open_database, open_offline_reader};
use nexcab_platform::paths::InstanceLock;
use nexcab_protocol::message::{
    DirectoryEntry, DirectoryUpdate, EndpointType, ServiceStatus, ServiceSummary,
};
use rusqlite::params;

const PEER_A: &str = "a3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567";
const PEER_B: &str = "b4e9d3e20123456789abcdef0123456789abcdef0123456789abcdef01234567";
const PEER_C: &str = "c5fae4f30123456789abcdef0123456789abcdef0123456789abcdef01234567";
const GRANT_1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const GRANT_2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn coordinator(path: &Path, node_id: &str) -> DirectorySyncCoordinator {
    // The coordinator requires an existing complete v1 database; restart
    // scenarios reuse the same path, so create it only when missing.
    if !path.exists() {
        create_database(path, node_id).expect("create complete v1 database fixture");
    }
    DirectorySyncCoordinator::open(path, node_id).expect("open coordinator")
}

fn set_relation(path: &Path, peer: &str, direction: &str, state: &str, grant_id: &str) {
    let (connection, _) = open_database(path).expect("open relation fixture");
    connection
        .execute(
            "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
             VALUES (?1, ?2, ?3, 1, ?4, 'op-test') \
             ON CONFLICT(peer, direction) DO UPDATE SET \
                 state = excluded.state, grant_id = excluded.grant_id",
            params![peer, direction, state, grant_id],
        )
        .expect("upsert relation");
}

fn http_entry(entry_id: &str, name: &str, endpoint: &str, upstream: &str) -> ServiceEntry {
    ServiceEntry {
        ws: None,
        entry_id: entry_id.to_owned(),
        name: name.to_owned(),
        endpoint_type: CoreEndpointType::HttpPath,
        endpoint: Some(endpoint.to_owned()),
        upstream: Upstream::parse(upstream, CoreEndpointType::HttpPath, entry_id)
            .expect("valid upstream"),
        visibility: None,
        auth: false,
        health_check: None,
    }
}

fn tcp_entry(entry_id: &str, name: &str, upstream: &str) -> ServiceEntry {
    ServiceEntry {
        ws: None,
        entry_id: entry_id.to_owned(),
        name: name.to_owned(),
        endpoint_type: CoreEndpointType::TcpPort,
        endpoint: None,
        upstream: Upstream::parse(upstream, CoreEndpointType::TcpPort, entry_id)
            .expect("valid upstream"),
        visibility: None,
        auth: false,
        health_check: None,
    }
}

fn group(id: &str, name: &str, visibility: Visibility, entries: Vec<ServiceEntry>) -> ServiceGroup {
    ServiceGroup {
        group_id: id.to_owned(),
        name: name.to_owned(),
        visibility,
        enabled: true,
        health_check: None,
        entries,
    }
}

fn snapshot(groups: Vec<ServiceGroup>) -> RouteSnapshot {
    RouteSnapshot::build(1, groups).expect("valid snapshot")
}

fn summary(entry_id: &str, name: &str, group_id: &str) -> ServiceSummary {
    ServiceSummary {
        entry_id: entry_id.to_owned(),
        name: name.to_owned(),
        endpoint_type: EndpointType::TcpPort,
        endpoint: None,
        group_id: group_id.to_owned(),
        group_name: "Group".to_owned(),
    }
}

fn update(
    source: &str,
    version: u64,
    grant: Option<&str>,
    entries: Vec<DirectoryEntry>,
) -> DirectoryUpdate {
    DirectoryUpdate {
        node_id: source.to_owned(),
        node_name: "node-b".to_owned(),
        version,
        entries,
        grant_id: grant.map(str::to_owned),
    }
}

fn entry(entry_id: &str, name: &str) -> DirectoryEntry {
    DirectoryEntry {
        service: summary(entry_id, name, "g"),
        status: ServiceStatus::Unknown,
        last_updated: 0,
    }
}

fn setup_consumer(
    path: &Path,
    peer: &str,
    generation: u64,
    grant: &str,
) -> DirectorySyncCoordinator {
    let coord = coordinator(path, PEER_B);
    set_relation(path, peer, "outbound", "active", grant);
    coord.on_session_ready(peer, generation);
    coord
}

#[test]
fn publish_filters_to_shared_entries_and_never_leaks_upstream() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = coordinator(&path, PEER_A);
    let snap = snapshot(vec![
        group(
            "shared-grp",
            "Shared",
            Visibility::Shared,
            vec![
                http_entry("api", "API", "/api/", "http://127.0.0.1:18080"),
                tcp_entry("db", "DB", "127.0.0.1:15432"),
            ],
        ),
        group(
            "local-grp",
            "Local",
            Visibility::Local,
            vec![tcp_entry("secret", "Secret", "127.0.0.1:19999")],
        ),
        ServiceGroup {
            group_id: "disabled".to_owned(),
            name: "Disabled".to_owned(),
            visibility: Visibility::Shared,
            enabled: false,
            health_check: None,
            entries: vec![tcp_entry("off", "Off", "127.0.0.1:20000")],
        },
    ]);
    let (outcome, published) = coord.publish_shared("node-a", &snap).expect("publish");
    assert_eq!(
        outcome,
        PublishOutcome::Published {
            version: 1,
            digest: published.digest.clone()
        }
    );
    let ids: Vec<&str> = published
        .snapshot
        .entries
        .iter()
        .map(|entry| entry.service.entry_id.as_str())
        .collect();
    assert_eq!(ids, vec!["api", "db"]);
    assert_eq!(
        published.snapshot.entries[0].service.endpoint.as_deref(),
        Some("/api/")
    );
    assert_eq!(published.snapshot.entries[1].service.endpoint, None);
    let encoded = format!("{:?}", published.snapshot);
    assert!(
        !encoded.contains("18080"),
        "upstream must not leak: {encoded}"
    );
    assert!(
        !encoded.contains("15432"),
        "upstream must not leak: {encoded}"
    );
    assert!(
        !encoded.contains("upstream"),
        "upstream must not leak: {encoded}"
    );
    assert!(!encoded.contains("secret"));
    assert!(!encoded.contains("off"));

    let served = {
        set_relation(&path, PEER_B, "inbound", "active", GRANT_1);
        coord.on_session_ready(PEER_B, 7);
        coord
            .serve_directory_sync(PEER_B, 7, GRANT_1)
            .expect("serve")
    };
    assert_eq!(served.grant_id.as_deref(), Some(GRANT_1));
    assert!(!format!("{served:?}").contains("18080"));
}

#[test]
fn publish_version_is_monotonic_across_changes_and_restarts() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = coordinator(&path, PEER_A);

    let empty = snapshot(vec![]);
    let (outcome, _) = coord
        .publish_shared("node-a", &empty)
        .expect("publish empty");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 1, .. }
    ));

    // Unchanged content keeps the same version.
    let (outcome, _) = coord.publish_shared("node-a", &empty).expect("republish");
    assert!(matches!(
        outcome,
        PublishOutcome::Unchanged { version: 1, .. }
    ));

    // Health-like status changes are not part of publication input; adding an
    // entry increments the version.
    let one = snapshot(vec![group(
        "g",
        "Group",
        Visibility::Shared,
        vec![tcp_entry("api", "API", "127.0.0.1:1001")],
    )]);
    let (outcome, _) = coord.publish_shared("node-a", &one).expect("publish one");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 2, .. }
    ));

    // Restart rebuild persists a strictly higher version even though the TOML
    // content is unchanged; runtime no-change republish after that keeps it.
    drop(coord);
    let coord = coordinator(&path, PEER_A);
    let (outcome, _) = coord
        .publish_at_startup("node-a", &one)
        .expect("startup rebuild after restart");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 3, .. }
    ));
    let (outcome, _) = coord
        .publish_shared("node-a", &one)
        .expect("runtime no-change republish");
    assert!(matches!(
        outcome,
        PublishOutcome::Unchanged { version: 3, .. }
    ));
    let two = snapshot(vec![group(
        "g",
        "Group",
        Visibility::Shared,
        vec![
            tcp_entry("api", "API", "127.0.0.1:1001"),
            tcp_entry("metrics", "Metrics", "127.0.0.1:1002"),
        ],
    )]);
    let (outcome, _) = coord.publish_shared("node-a", &two).expect("publish two");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 4, .. }
    ));

    // Removing the last shared service publishes an empty snapshot with a
    // higher version.
    let (outcome, published) = coord
        .publish_shared("node-a", &empty)
        .expect("publish empty again");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 5, .. }
    ));
    assert!(published.snapshot.entries.is_empty());
}

#[test]
fn consumer_applies_add_change_delete_and_ignores_stale_snapshots() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = setup_consumer(&path, PEER_A, 1, GRANT_1);

    let v1 = update(
        PEER_A,
        1,
        Some(GRANT_1),
        vec![entry("api", "API"), entry("db", "DB")],
    );
    assert_eq!(
        coord
            .apply_snapshot(PEER_A, 1, GRANT_1, &v1)
            .expect("apply v1"),
        ApplyOutcome::Applied {
            source: PEER_A.to_owned(),
            version: 1
        }
    );
    assert_eq!(
        coord
            .projection(PEER_A)
            .expect("projection")
            .unwrap()
            .entries
            .len(),
        2
    );

    // Added and changed entries replace the whole source snapshot.
    let v2 = update(
        PEER_A,
        2,
        Some(GRANT_1),
        vec![entry("api", "API v2"), entry("metrics", "Metrics")],
    );
    assert_eq!(
        coord
            .apply_snapshot(PEER_A, 1, GRANT_1, &v2)
            .expect("apply v2"),
        ApplyOutcome::Applied {
            source: PEER_A.to_owned(),
            version: 2
        }
    );
    let projection = coord.projection(PEER_A).expect("projection").unwrap();
    assert_eq!(projection.version, 2);
    assert_eq!(
        projection
            .entries
            .iter()
            .map(|entry| entry.service.entry_id.as_str())
            .collect::<Vec<_>>(),
        vec!["api", "metrics"]
    );
    assert_eq!(projection.entries[0].service.name, "API v2");

    // An out-of-order older push is ignored and does not regress the watermark
    // or projection (and does not raise a rollback diagnostic).
    assert_eq!(
        coord
            .apply_push(PEER_A, 1, GRANT_1, &v1)
            .expect("stale push"),
        ApplyOutcome::Stale {
            source: PEER_A.to_owned(),
            local_version: 2,
            received_version: 1
        }
    );
    assert_eq!(
        coord.watermark(PEER_A).expect("watermark").unwrap().version,
        2
    );
    assert_eq!(
        coord
            .projection(PEER_A)
            .expect("projection")
            .unwrap()
            .version,
        2
    );

    // Empty snapshot deletes the visible projection but keeps the watermark.
    let v3 = update(PEER_A, 3, Some(GRANT_1), vec![]);
    assert_eq!(
        coord
            .apply_snapshot(PEER_A, 1, GRANT_1, &v3)
            .expect("apply empty"),
        ApplyOutcome::Applied {
            source: PEER_A.to_owned(),
            version: 3
        }
    );
    assert!(coord.projection(PEER_A).expect("projection").is_none());
    assert_eq!(
        coord.watermark(PEER_A).expect("watermark").unwrap().version,
        3
    );
}

#[test]
fn equal_version_same_content_confirms_and_different_content_conflicts() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = setup_consumer(&path, PEER_A, 1, GRANT_1);
    let v1 = update(PEER_A, 1, Some(GRANT_1), vec![entry("api", "API")]);
    coord
        .apply_snapshot(PEER_A, 1, GRANT_1, &v1)
        .expect("apply");

    assert_eq!(
        coord
            .apply_snapshot(PEER_A, 1, GRANT_1, &v1)
            .expect("idempotent"),
        ApplyOutcome::Synced {
            source: PEER_A.to_owned(),
            version: 1
        }
    );
    let before = coord.projection(PEER_A).expect("projection");
    let conflicting = update(PEER_A, 1, Some(GRANT_1), vec![entry("api", "Other")]);
    let error = coord
        .apply_snapshot(PEER_A, 1, GRANT_1, &conflicting)
        .expect_err("equal version different content must be rejected");
    assert!(matches!(
        error,
        DirectorySyncError::VersionConflict { ref source, version: 1 } if source == PEER_A
    ));
    assert_eq!(coord.projection(PEER_A).expect("projection"), before);
    assert_eq!(
        coord.watermark(PEER_A).expect("watermark").unwrap().version,
        1
    );
}

#[test]
fn same_name_services_stay_isolated_per_source_and_never_forward() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = setup_consumer(&path, PEER_A, 1, GRANT_1);
    set_relation(&path, PEER_C, "outbound", "active", GRANT_2);
    coord.on_session_ready(PEER_C, 1);
    coord
        .apply_snapshot(
            PEER_A,
            1,
            GRANT_1,
            &update(PEER_A, 1, Some(GRANT_1), vec![entry("api", "API on A")]),
        )
        .expect("apply A");
    coord
        .apply_snapshot(
            PEER_C,
            1,
            GRANT_2,
            &update(PEER_C, 1, Some(GRANT_2), vec![entry("api", "API on C")]),
        )
        .expect("apply C");
    let projection_a = coord.projection(PEER_A).expect("A").unwrap();
    let projection_c = coord.projection(PEER_C).expect("C").unwrap();
    assert_eq!(projection_a.node_id, PEER_A);
    assert_eq!(projection_c.node_id, PEER_C);
    assert_eq!(projection_a.entries[0].service.name, "API on A");
    assert_eq!(projection_c.entries[0].service.name, "API on C");

    // The local node (B) never forwards remote projections (A/C) in its own
    // publication; it only publishes its own shared services.
    let local = snapshot(vec![group(
        "g",
        "Group",
        Visibility::Shared,
        vec![tcp_entry("local-api", "Local API", "127.0.0.1:1000")],
    )]);
    let (_, published) = coord
        .publish_shared("node-b", &local)
        .expect("publish local");
    let ids: Vec<&str> = published
        .snapshot
        .entries
        .iter()
        .map(|entry| entry.service.entry_id.as_str())
        .collect();
    assert_eq!(ids, vec!["local-api"]);
}

#[test]
fn old_generation_snapshot_is_rejected_without_touching_disk() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = setup_consumer(&path, PEER_A, 1, GRANT_1);
    coord
        .apply_snapshot(
            PEER_A,
            1,
            GRANT_1,
            &update(PEER_A, 1, Some(GRANT_1), vec![entry("api", "API")]),
        )
        .expect("apply gen1");

    // Session replaced by generation 2.
    coord.on_session_ready(PEER_A, 2);
    let late = update(PEER_A, 2, Some(GRANT_1), vec![entry("api", "Late")]);
    let error = coord
        .apply_snapshot(PEER_A, 1, GRANT_1, &late)
        .expect_err("old generation must be rejected");
    assert!(matches!(
        error,
        DirectorySyncError::GenerationMismatch {
            expected: 2,
            actual: 1,
            ..
        }
    ));
    assert_eq!(
        coord.watermark(PEER_A).expect("watermark").unwrap().version,
        1
    );
    assert_eq!(
        coord
            .projection(PEER_A)
            .expect("projection")
            .unwrap()
            .version,
        1
    );

    // A closed generation can never write either.
    coord.on_session_closed(PEER_A, 2);
    let error = coord
        .apply_snapshot(PEER_A, 2, GRANT_1, &late)
        .expect_err("closed generation must be rejected");
    assert!(matches!(error, DirectorySyncError::NotReady { .. }));
    assert_eq!(
        coord.watermark(PEER_A).expect("watermark").unwrap().version,
        1
    );
    assert!(
        coord
            .projection(PEER_A)
            .expect("projection")
            .is_none_or(|p| p.version == 1)
    );
}

#[test]
fn revoked_grant_late_response_cannot_write_or_rebuild_projection() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = setup_consumer(&path, PEER_A, 1, GRANT_1);
    let v1 = update(PEER_A, 1, Some(GRANT_1), vec![entry("api", "API")]);
    coord
        .apply_snapshot(PEER_A, 1, GRANT_1, &v1)
        .expect("apply v1");

    // Revocation removes the visible projection but keeps watermark + digest.
    assert!(coord.revoke_outbound(PEER_A).expect("revoke"));
    assert!(coord.projection(PEER_A).expect("projection").is_none());
    assert_eq!(
        coord.watermark(PEER_A).expect("watermark").unwrap().version,
        1
    );
    assert!(!coord.is_routable(PEER_A).expect("routable"));

    // Late response on the old grant (relation revoked in the same database)
    // must not rebuild the projection.
    set_relation(&path, PEER_A, "outbound", "revoked", GRANT_1);
    let error = coord
        .apply_snapshot(PEER_A, 1, GRANT_1, &v1)
        .expect_err("revoked grant must be rejected");
    assert!(matches!(error, DirectorySyncError::Unauthorized { .. }));
    assert!(coord.projection(PEER_A).expect("projection").is_none());
    assert_eq!(
        coord.watermark(PEER_A).expect("watermark").unwrap().version,
        1
    );

    // Re-authorization with a new grant on the current generation may rebuild
    // the equal-version equal-content projection.
    set_relation(&path, PEER_A, "outbound", "active", GRANT_2);
    let rebuilt = update(PEER_A, 1, Some(GRANT_2), vec![entry("api", "API")]);
    assert_eq!(
        coord
            .apply_snapshot(PEER_A, 1, GRANT_2, &rebuilt)
            .expect("rebuild"),
        ApplyOutcome::Rebuilt {
            source: PEER_A.to_owned(),
            version: 1
        }
    );
    assert!(coord.projection(PEER_A).expect("projection").is_some());
    assert!(coord.is_routable(PEER_A).expect("routable"));

    // The old grant response arriving after rebuild is still rejected.
    let error = coord
        .apply_snapshot(PEER_A, 1, GRANT_1, &v1)
        .expect_err("old grant must stay rejected");
    assert!(matches!(error, DirectorySyncError::Unauthorized { .. }));
    assert_eq!(
        coord
            .projection(PEER_A)
            .expect("projection")
            .unwrap()
            .entries[0]
            .service
            .name,
        "API"
    );
}

#[test]
fn revocation_linearizes_with_concurrent_late_old_generation_responses() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = Arc::new(setup_consumer(&path, PEER_A, 1, GRANT_1));
    coord
        .apply_snapshot(
            PEER_A,
            1,
            GRANT_1,
            &update(PEER_A, 1, Some(GRANT_1), vec![entry("api", "API")]),
        )
        .expect("seed");
    coord.on_session_ready(PEER_A, 2);

    let stale = update(PEER_A, 2, Some(GRANT_1), vec![entry("api", "Late")]);
    let barrier = Arc::new(Barrier::new(2));
    let apply_coord = Arc::clone(&coord);
    let apply_barrier = Arc::clone(&barrier);
    let applier = std::thread::spawn(move || {
        apply_barrier.wait();
        let mut rejected = 0;
        for _ in 0..20 {
            if apply_coord
                .apply_snapshot(PEER_A, 1, GRANT_1, &stale)
                .is_err()
            {
                rejected += 1;
            }
        }
        rejected
    });
    barrier.wait();
    // Revoke relation and projection concurrently with the old-gen writer.
    set_relation(&path, PEER_A, "outbound", "revoked", GRANT_1);
    coord.revoke_outbound(PEER_A).expect("revoke");
    let rejected = applier.join().expect("join");
    assert_eq!(rejected, 20, "old generation writes must all be rejected");
    assert!(coord.projection(PEER_A).expect("projection").is_none());
    assert_eq!(
        coord.watermark(PEER_A).expect("watermark").unwrap().version,
        1
    );
}

#[test]
fn owner_serves_only_matching_inbound_grant_and_current_generation() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let owner = coordinator(&path, PEER_A);
    let empty = snapshot(vec![group(
        "g",
        "Group",
        Visibility::Shared,
        vec![tcp_entry("api", "API", "127.0.0.1:1001")],
    )]);
    owner.publish_shared("node-a", &empty).expect("publish");

    let error = owner
        .serve_directory_sync(PEER_B, 1, GRANT_1)
        .expect_err("no ready session");
    assert!(matches!(error, DirectorySyncError::NotReady { .. }));

    owner.on_session_ready(PEER_B, 1);
    let error = owner
        .serve_directory_sync(PEER_B, 1, GRANT_1)
        .expect_err("no inbound grant");
    assert!(matches!(error, DirectorySyncError::Unauthorized { .. }));

    set_relation(&path, PEER_B, "inbound", "active", GRANT_1);
    let update = owner
        .serve_directory_sync(PEER_B, 1, GRANT_1)
        .expect("serve");
    assert_eq!(update.grant_id.as_deref(), Some(GRANT_1));
    assert_eq!(update.node_id, PEER_A);

    let error = owner
        .serve_directory_sync(PEER_B, 1, GRANT_2)
        .expect_err("wrong grant");
    assert!(matches!(error, DirectorySyncError::Unauthorized { .. }));

    // Revoked inbound grant refuses service even though publication exists.
    set_relation(&path, PEER_B, "inbound", "revoked", GRANT_1);
    let error = owner
        .serve_directory_sync(PEER_B, 1, GRANT_1)
        .expect_err("revoked inbound");
    assert!(matches!(error, DirectorySyncError::Unauthorized { .. }));

    // Error `Debug`/`Display` must not leak upstream or private services.
    let rendered = format!("{update:?}");
    assert!(!rendered.contains("1001"));
    assert!(!rendered.contains("upstream"));
}

#[test]
fn a_live_watermark_reader_does_not_block_an_empty_directory_commit() {
    use rusqlite::{Connection, OpenFlags, OptionalExtension};
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("sync.sqlite");
    let coord = setup_consumer(&path, PEER_A, 1, GRANT_1);
    // The ordinary two-daemon restart case reads committed watermarks via
    // a separate read-only connection. Keep that snapshot open across the
    // writer's commit so the coverage does not depend on polling speed.
    let mut reader = Connection::open_with_flags(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    reader.busy_timeout(Duration::ZERO).unwrap();
    let observed = |connection: &Connection| -> Option<i64> {
        connection
            .query_row(
                "SELECT version FROM remote_directory_watermarks WHERE source_node_id = ?1",
                [PEER_A],
                |row| row.get(0),
            )
            .optional()
            .unwrap()
    };
    let first = reader.transaction().unwrap();
    assert_eq!(observed(&first), None);
    let update = update(PEER_A, 2, Some(GRANT_1), vec![]);
    coord.apply_snapshot(PEER_A, 1, GRANT_1, &update).unwrap();
    assert_eq!(coord.sync_status(PEER_A).unwrap().state, SyncState::Synced);
    assert_eq!(observed(&first), None);
    first.commit().unwrap();
    assert_eq!(observed(&reader), Some(2));

    // A later Ready generation still has to confirm even an equal version.
    coord.on_session_closed(PEER_A, 1);
    coord.on_session_ready(PEER_A, 2);
    let second = reader.transaction().unwrap();
    assert_eq!(observed(&second), Some(2));
    assert!(matches!(
        coord.apply_snapshot(PEER_A, 2, GRANT_1, &update).unwrap(),
        ApplyOutcome::Synced { version: 2, .. }
    ));
    let mut newer = update;
    newer.version = 3;
    coord.apply_snapshot(PEER_A, 2, GRANT_1, &newer).unwrap();
    let status = coord.sync_status(PEER_A).unwrap();
    assert_eq!(status.generation, Some(2));
    assert_eq!(status.state, SyncState::Synced);
    assert_eq!(status.watermark.unwrap().version, 3);
    assert!(status.projection_version.is_none());
    assert_eq!(observed(&second), Some(2));
    second.commit().unwrap();
    assert_eq!(observed(&reader), Some(3));
}

#[test]
fn disconnect_keeps_watermark_offline_and_equal_version_reconnect_resyncs() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = setup_consumer(&path, PEER_A, 1, GRANT_1);
    let v1 = update(PEER_A, 1, Some(GRANT_1), vec![entry("api", "API")]);
    coord
        .apply_snapshot(PEER_A, 1, GRANT_1, &v1)
        .expect("apply v1");
    assert_eq!(
        coord.sync_status(PEER_A).expect("status").state,
        SyncState::Synced
    );

    coord.on_session_closed(PEER_A, 1);
    let offline = coord.sync_status(PEER_A).expect("offline status");
    assert_eq!(offline.state, SyncState::Offline);
    assert_eq!(offline.watermark.as_ref().unwrap().version, 1);
    assert!(coord.projection(PEER_A).expect("projection").is_some());
    assert!(!coord.is_routable(PEER_A).expect("offline not routable"));

    // Reconnect at a new generation: the same-version, same-content full
    // response confirms synced and clears offline.
    coord.on_session_ready(PEER_A, 2);
    assert_eq!(
        coord.sync_status(PEER_A).expect("status").state,
        SyncState::Offline
    );
    let outcome = coord
        .apply_snapshot(PEER_A, 2, GRANT_1, &v1)
        .expect("resync");
    assert_eq!(
        outcome,
        ApplyOutcome::Synced {
            source: PEER_A.to_owned(),
            version: 1
        }
    );
    assert_eq!(
        coord.sync_status(PEER_A).expect("status").state,
        SyncState::Synced
    );
    assert!(coord.is_routable(PEER_A).expect("routable"));
}

#[test]
fn grant_mismatch_and_source_mismatch_are_protocol_errors() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = setup_consumer(&path, PEER_A, 1, GRANT_1);
    let wrong_grant = update(PEER_A, 1, Some(GRANT_2), vec![entry("api", "API")]);
    let error = coord
        .apply_snapshot(PEER_A, 1, GRANT_1, &wrong_grant)
        .expect_err("response grant must match request grant");
    assert!(matches!(error, DirectorySyncError::GrantMismatch { .. }));

    let no_grant = update(PEER_A, 1, None, vec![entry("api", "API")]);
    let error = coord
        .apply_snapshot(PEER_A, 1, GRANT_1, &no_grant)
        .expect_err("P2 responses must carry grant_id");
    assert!(matches!(error, DirectorySyncError::GrantMismatch { .. }));

    let wrong_source = update(PEER_C, 1, Some(GRANT_1), vec![entry("api", "API")]);
    let error = coord
        .apply_snapshot(PEER_A, 1, GRANT_1, &wrong_source)
        .expect_err("source must equal authenticated peer");
    assert!(matches!(error, DirectorySyncError::SourceMismatch { .. }));
    assert!(coord.projection(PEER_A).expect("projection").is_none());

    let zero_version = update(PEER_A, 0, Some(GRANT_1), vec![entry("api", "API")]);
    let error = coord
        .apply_snapshot(PEER_A, 1, GRANT_1, &zero_version)
        .expect_err("version 0 must be rejected");
    assert!(matches!(
        error,
        DirectorySyncError::InvalidVersion { version: 0 }
    ));
}

#[test]
fn watermark_and_projection_survive_coordinator_restart() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    {
        let coord = setup_consumer(&path, PEER_A, 1, GRANT_1);
        coord
            .apply_snapshot(
                PEER_A,
                1,
                GRANT_1,
                &update(PEER_A, 5, Some(GRANT_1), vec![entry("api", "API")]),
            )
            .expect("apply");
        coord.revoke_outbound(PEER_A).expect("revoke");
    }
    let coord = coordinator(&path, PEER_B);
    let status = coord.sync_status(PEER_A).expect("status after restart");
    assert_eq!(status.state, SyncState::Offline);
    assert_eq!(status.watermark.as_ref().unwrap().version, 5);
    assert_eq!(status.projection_version, None);
    assert!(!coord.is_routable(PEER_A).expect("routable"));

    // After restart a full reconnect response re-confirms the watermark.
    set_relation(&path, PEER_A, "outbound", "active", GRANT_1);
    coord.on_session_ready(PEER_A, 3);
    let outcome = coord
        .apply_snapshot(
            PEER_A,
            3,
            GRANT_1,
            &update(PEER_A, 5, Some(GRANT_1), vec![entry("api", "API")]),
        )
        .expect("reconfirm");
    assert_eq!(
        outcome,
        ApplyOutcome::Rebuilt {
            source: PEER_A.to_owned(),
            version: 5
        }
    );
    assert!(coord.is_routable(PEER_A).expect("routable"));
}

#[test]
fn reconnect_full_response_below_watermark_blocks_routing_and_keeps_watermark() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = setup_consumer(&path, PEER_A, 1, GRANT_1);
    let v5 = update(PEER_A, 5, Some(GRANT_1), vec![entry("api", "API v5")]);
    coord
        .apply_snapshot(PEER_A, 1, GRANT_1, &v5)
        .expect("seed v5");
    assert!(coord.is_routable(PEER_A).expect("routable"));

    // Session drops, reconnects at a new generation, and the owner full
    // response is an older version (data restore / rollback on the owner).
    coord.on_session_closed(PEER_A, 1);
    coord.on_session_ready(PEER_A, 2);
    let older = update(
        PEER_A,
        2,
        Some(GRANT_1),
        vec![entry("api", "API v2 restored")],
    );
    let outcome = coord
        .apply_snapshot(PEER_A, 2, GRANT_1, &older)
        .expect("rollback is a diagnostic outcome, not a disk write");
    assert_eq!(
        outcome,
        ApplyOutcome::OwnerRollback {
            source: PEER_A.to_owned(),
            local_version: 5,
            received_version: 2
        }
    );
    // Watermark and projection are retained, routing is blocked and the
    // diagnostic explicitly names the versions for manual recovery.
    let watermark = coord.watermark(PEER_A).expect("watermark").unwrap();
    assert_eq!(watermark.version, 5);
    let projection = coord.projection(PEER_A).expect("projection").unwrap();
    assert_eq!(projection.version, 5);
    let status = coord.sync_status(PEER_A).expect("status");
    assert_eq!(status.state, SyncState::RollbackBlocked);
    assert_eq!(status.projection_version, Some(5));
    assert_eq!(
        status.rollback,
        Some(nexcab_daemon::directory_sync::RollbackDiagnostic {
            local_watermark_version: 5,
            received_version: 2
        })
    );
    assert!(!coord.is_routable(PEER_A).expect("blocked from routing"));

    // A same-generation old push arriving while blocked neither writes nor
    // clears the rollback diagnostic.
    let old_push = update(PEER_A, 4, Some(GRANT_1), vec![entry("api", "Old push")]);
    assert_eq!(
        coord
            .apply_push(PEER_A, 2, GRANT_1, &old_push)
            .expect("old push"),
        ApplyOutcome::Stale {
            source: PEER_A.to_owned(),
            local_version: 5,
            received_version: 4
        }
    );
    assert_eq!(
        coord.sync_status(PEER_A).expect("status").state,
        SyncState::RollbackBlocked
    );
    assert_eq!(
        coord.watermark(PEER_A).expect("watermark").unwrap().version,
        5
    );

    // Manual recovery restores the owner version; the next full response with
    // the equal watermark version and content confirms synced and re-enables
    // routing while keeping the watermark.
    let recovered = update(PEER_A, 5, Some(GRANT_1), vec![entry("api", "API v5")]);
    let outcome = coord
        .apply_snapshot(PEER_A, 2, GRANT_1, &recovered)
        .expect("recovered full response");
    assert_eq!(
        outcome,
        ApplyOutcome::Synced {
            source: PEER_A.to_owned(),
            version: 5
        }
    );
    let status = coord.sync_status(PEER_A).expect("status");
    assert_eq!(status.state, SyncState::Synced);
    assert_eq!(status.rollback, None);
    assert_eq!(status.watermark.as_ref().unwrap().version, 5);
    assert!(coord.is_routable(PEER_A).expect("routable after recovery"));
}

#[test]
fn same_generation_out_of_order_push_is_not_reported_as_owner_rollback() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = setup_consumer(&path, PEER_A, 1, GRANT_1);
    let v3 = update(PEER_A, 3, Some(GRANT_1), vec![entry("api", "API v3")]);
    coord.apply_snapshot(PEER_A, 1, GRANT_1, &v3).expect("v3");
    // Same generation, old push delivered late: ignored silently.
    let v2 = update(PEER_A, 2, Some(GRANT_1), vec![entry("api", "API v2")]);
    assert_eq!(
        coord.apply_push(PEER_A, 1, GRANT_1, &v2).expect("old push"),
        ApplyOutcome::Stale {
            source: PEER_A.to_owned(),
            local_version: 3,
            received_version: 2
        }
    );
    let status = coord.sync_status(PEER_A).expect("status");
    assert_eq!(status.state, SyncState::Synced);
    assert_eq!(status.rollback, None);
    assert!(coord.is_routable(PEER_A).expect("still routable"));
    assert_eq!(
        coord.watermark(PEER_A).expect("watermark").unwrap().version,
        3
    );
    let projection = coord.projection(PEER_A).expect("projection").unwrap();
    assert_eq!(projection.version, 3);
    assert_eq!(projection.entries[0].service.name, "API v3");
}

#[test]
fn concurrent_push_ahead_of_delayed_pull_response_does_not_report_rollback() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = setup_consumer(&path, PEER_A, 1, GRANT_1);
    let v1 = update(PEER_A, 1, Some(GRANT_1), vec![entry("api", "API v1")]);
    coord
        .apply_snapshot(PEER_A, 1, GRANT_1, &v1)
        .expect("gen1 v1");

    // New Ready generation starts with durable watermark 1; our full pull
    // request is issued against owner version 1.
    coord.on_session_closed(PEER_A, 1);
    coord.on_session_ready(PEER_A, 2);
    assert_eq!(
        coord.sync_status(PEER_A).expect("status").state,
        SyncState::Offline
    );

    // A concurrent higher-version push arrives first and advances the cache.
    let v3 = update(PEER_A, 3, Some(GRANT_1), vec![entry("api", "API v3")]);
    assert_eq!(
        coord
            .apply_push(PEER_A, 2, GRANT_1, &v3)
            .expect("push v3 first"),
        ApplyOutcome::Applied {
            source: PEER_A.to_owned(),
            version: 3
        }
    );
    assert_eq!(coord.watermark(PEER_A).expect("wm").unwrap().version, 3);
    assert!(coord.is_routable(PEER_A).expect("routable"));

    // The delayed full response from the pull request carries v1 (< current
    // watermark 3, but equal to the generation-start watermark 1): it must be
    // ignored as stale and must not raise a rollback alarm or block routing.
    let outcome = coord
        .apply_snapshot(PEER_A, 2, GRANT_1, &v1)
        .expect("delayed pull response");
    assert_eq!(
        outcome,
        ApplyOutcome::Stale {
            source: PEER_A.to_owned(),
            local_version: 3,
            received_version: 1
        }
    );
    let status = coord.sync_status(PEER_A).expect("status");
    assert_eq!(status.state, SyncState::Synced);
    assert_eq!(status.rollback, None);
    assert_eq!(status.watermark.as_ref().unwrap().version, 3);
    assert_eq!(
        coord
            .projection(PEER_A)
            .expect("projection")
            .unwrap()
            .version,
        3
    );
    assert!(coord.is_routable(PEER_A).expect("still routable"));
}

#[test]
fn startup_rebuild_increments_version_and_closes_crash_window() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let content = snapshot(vec![group(
        "g",
        "Group",
        Visibility::Shared,
        vec![tcp_entry("api", "API", "127.0.0.1:1001")],
    )]);

    let coord = coordinator(&path, PEER_A);
    let (outcome, published) = coord
        .publish_at_startup("node-a", &content)
        .expect("first startup");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 1, .. }
    ));
    assert_eq!(published.snapshot.version, 1);
    drop(coord);

    // Second startup with identical TOML content must allocate a higher
    // version and persist it.
    let coord = coordinator(&path, PEER_A);
    let (outcome, published) = coord
        .publish_at_startup("node-a", &content)
        .expect("second startup");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 2, .. }
    ));
    assert_eq!(published.snapshot.version, 2);
    assert_eq!(coord.local_publication().expect("pub").unwrap().version, 2);

    // Crash window: version 2 was persisted before any remote publish/serve;
    // the next startup still allocates a strictly higher version instead of
    // regressing or reusing the persisted one.
    drop(coord);
    let coord = coordinator(&path, PEER_A);
    let (outcome, published) = coord
        .publish_at_startup("node-a", &content)
        .expect("startup after crash window");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 3, .. }
    ));
    assert_eq!(published.snapshot.version, 3);
    assert_eq!(coord.local_publication().expect("pub").unwrap().version, 3);

    // The persisted version is the one served to authorized peers.
    set_relation(&path, PEER_B, "inbound", "active", GRANT_1);
    coord.on_session_ready(PEER_B, 1);
    let served = coord
        .serve_directory_sync(PEER_B, 1, GRANT_1)
        .expect("serve after startup");
    assert_eq!(served.version, 3);
    assert_eq!(served.grant_id.as_deref(), Some(GRANT_1));
}

#[test]
fn runtime_no_change_republish_does_not_increment_version() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = coordinator(&path, PEER_A);
    let content = snapshot(vec![group(
        "g",
        "Group",
        Visibility::Shared,
        vec![tcp_entry("api", "API", "127.0.0.1:1001")],
    )]);
    let (outcome, _) = coord
        .publish_at_startup("node-a", &content)
        .expect("startup v1");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 1, .. }
    ));

    // Running node: unchanged content (including health/status-only changes,
    // which are not part of the publication input) keeps the version.
    for _ in 0..3 {
        let (outcome, published) = coord
            .publish_shared("node-a", &content)
            .expect("no-change republish");
        assert!(matches!(
            outcome,
            PublishOutcome::Unchanged { version: 1, .. }
        ));
        assert_eq!(published.snapshot.version, 1);
    }
    let changed = snapshot(vec![group(
        "g",
        "Group",
        Visibility::Shared,
        vec![tcp_entry("api", "API v2", "127.0.0.1:1001")],
    )]);
    let (outcome, _) = coord.publish_shared("node-a", &changed).expect("change");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 2, .. }
    ));
    let (outcome, _) = coord
        .publish_shared("node-a", &changed)
        .expect("no-change after change");
    assert!(matches!(
        outcome,
        PublishOutcome::Unchanged { version: 2, .. }
    ));
}

#[test]
fn publication_failure_marks_remote_unavailable_and_recovers_on_retry() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = coordinator(&path, PEER_A);
    set_relation(&path, PEER_B, "inbound", "active", GRANT_1);
    coord.on_session_ready(PEER_B, 1);
    let original = snapshot(vec![group(
        "g",
        "Group",
        Visibility::Shared,
        vec![tcp_entry("api", "API", "127.0.0.1:1001")],
    )]);
    let changed = snapshot(vec![group(
        "g",
        "Group",
        Visibility::Shared,
        vec![
            tcp_entry("api", "API", "127.0.0.1:1001"),
            tcp_entry("metrics", "Metrics", "127.0.0.1:1002"),
        ],
    )]);
    let (outcome, _) = coord
        .publish_at_startup("node-a", &original)
        .expect("startup v1");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 1, .. }
    ));
    assert_eq!(
        coord
            .serve_directory_sync(PEER_B, 1, GRANT_1)
            .expect("serve v1")
            .version,
        1
    );

    // Inject a SQLite write failure for the publication upsert.
    let (injection, _) = open_database(&path).expect("open publication fault injector");
    injection
        .execute_batch(
            "CREATE TRIGGER fail_publication BEFORE INSERT ON local_directory_publications \
             BEGIN SELECT RAISE(ABORT, 'injected publication failure'); END;",
        )
        .expect("create failure trigger");
    let error = coord
        .publish_shared("node-a", &changed)
        .expect_err("injected write failure must fail the publication");
    assert!(
        !matches!(error, DirectorySyncError::VersionExhausted { .. }),
        "unexpected error: {error:?}"
    );
    assert!(!coord.publication_available());
    assert!(coord.publication_failure().is_some());
    // Persisted row is unchanged and remote serving is unavailable (the old
    // publication must not be served as fresh).
    assert_eq!(coord.local_publication().expect("pub").unwrap().version, 1);
    let serve_error = coord
        .serve_directory_sync(PEER_B, 1, GRANT_1)
        .expect_err("failed publication must block remote serving");
    assert!(matches!(
        serve_error,
        DirectorySyncError::PublicationUnavailable { .. }
    ));

    // Recovery: remove the failure and retry. Even publishing the content that
    // matches the persisted old row forces a fresh higher version because the
    // coordinator is in the unavailable state.
    injection
        .execute_batch("DROP TRIGGER fail_publication;")
        .expect("drop failure trigger");
    drop(injection);
    let (outcome, _) = coord
        .publish_shared("node-a", &original)
        .expect("recovery publish");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 2, .. }
    ));
    assert!(coord.publication_available());
    assert!(coord.publication_failure().is_none());
    assert_eq!(
        coord
            .serve_directory_sync(PEER_B, 1, GRANT_1)
            .expect("serve after recovery")
            .version,
        2
    );
    // A subsequent no-change republish keeps the recovered version.
    let (outcome, _) = coord
        .publish_shared("node-a", &original)
        .expect("no-change after recovery");
    assert!(matches!(
        outcome,
        PublishOutcome::Unchanged { version: 2, .. }
    ));
}

#[test]
fn version_exhaustion_fails_publish_and_keeps_remote_unavailable() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = coordinator(&path, PEER_A);
    set_relation(&path, PEER_B, "inbound", "active", GRANT_1);
    coord.on_session_ready(PEER_B, 1);
    let content = snapshot(vec![group(
        "g",
        "Group",
        Visibility::Shared,
        vec![tcp_entry("api", "API", "127.0.0.1:1001")],
    )]);
    coord
        .publish_at_startup("node-a", &content)
        .expect("startup v1");
    // Exhaust the version space directly in the isolated test database.
    {
        let (connection, _) = open_database(&path).expect("open version fixture");
        connection
            .execute(
                "UPDATE local_directory_publications SET version = ?1 WHERE node_id = ?2",
                params![i64::MAX, PEER_A],
            )
            .expect("exhaust version");
    }

    // Running-node change and startup rebuild both fail explicitly and never
    // regress or clear the persisted version.
    let changed = snapshot(vec![group(
        "g",
        "Group",
        Visibility::Shared,
        vec![tcp_entry("api", "API v2", "127.0.0.1:1001")],
    )]);
    let error = coord
        .publish_shared("node-a", &changed)
        .expect_err("running publish at max version must fail");
    assert!(matches!(error, DirectorySyncError::VersionExhausted { .. }));
    let error = coord
        .publish_at_startup("node-a", &content)
        .expect_err("startup rebuild at max version must fail");
    assert!(matches!(error, DirectorySyncError::VersionExhausted { .. }));
    assert!(!coord.publication_available());
    let serve_error = coord
        .serve_directory_sync(PEER_B, 1, GRANT_1)
        .expect_err("exhausted publication must not serve old snapshot");
    assert!(matches!(
        serve_error,
        DirectorySyncError::PublicationUnavailable { .. }
    ));
    coord.close().expect("close coordinator");
    assert_eq!(offline_publication_state(&path, PEER_A), (i64::MAX, 1));
}

// ---------------------------------------------------------------------------
// Bounded startup publication under SQLite lock contention.
//
// The helpers below hold a real `BEGIN IMMEDIATE` write lock on the same
// database from an independent connection, reproducing the concurrent SQLite
// writer that made the single-attempt startup publication fail the daemon
// start with `SQLITE_BUSY` instead of retrying.
// ---------------------------------------------------------------------------

/// Reads the durable version and row count once all fixture writers close.
fn offline_publication_state(path: &Path, node_id: &str) -> (i64, i64) {
    let _lock = InstanceLock::acquire(&path.with_extension("lock")).expect("fixture instance lock");
    let connection = open_offline_reader(path).expect("open offline publication reader");
    connection
        .query_row(
            "SELECT MAX(version), COUNT(*) FROM local_directory_publications WHERE node_id = ?1",
            [node_id],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )
        .expect("read persisted publication")
}

/// Holds a real database write lock until the test observes the first retry
/// or completes a cancellation while the lock is still held.
fn spawn_write_lock(path: &Path) -> (mpsc::Receiver<()>, mpsc::Sender<()>, thread::JoinHandle<()>) {
    let (held_tx, held_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let path = path.to_path_buf();
    let handle = thread::spawn(move || {
        let (connection, _) = open_database(&path).expect("open external fixture writer");
        connection
            .execute_batch("BEGIN IMMEDIATE")
            .expect("acquire BEGIN IMMEDIATE write lock");
        held_tx.send(()).expect("signal write lock held");
        let _ = release_rx.recv_timeout(Duration::from_secs(5));
        connection
            .execute_batch("ROLLBACK")
            .expect("release write lock");
    });
    (held_rx, release_tx, handle)
}

fn await_write_lock(held_rx: mpsc::Receiver<()>) {
    held_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("external write lock acquired within timeout");
}

fn observe_publication_contention(coord: &DirectorySyncCoordinator) -> mpsc::Receiver<()> {
    let (observed_tx, observed_rx) = mpsc::sync_channel(1);
    coord.set_log_sink(Arc::new(move |line| {
        if line.contains("startup directory publication contended") {
            let _ = observed_tx.try_send(());
        }
    }));
    observed_rx
}

#[test]
fn startup_publish_until_retries_after_writer_contention_and_persists_once() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = coordinator(&path, PEER_A);
    let content = snapshot(vec![group(
        "g",
        "Group",
        Visibility::Shared,
        vec![tcp_entry("api", "API", "127.0.0.1:1001")],
    )]);
    let (outcome, _) = coord
        .publish_at_startup("node-a", &content)
        .expect("startup v1");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 1, .. }
    ));

    let observed = observe_publication_contention(&coord);
    let (held_rx, release_tx, handle) = spawn_write_lock(&path);
    await_write_lock(held_rx);
    let releaser = thread::spawn(move || {
        observed
            .recv_timeout(Duration::from_secs(2))
            .expect("bounded retry observed writer contention");
        release_tx.send(()).expect("release external writer");
    });
    let deadline = Instant::now() + Duration::from_secs(3);
    let (outcome, published) = coord
        .publish_at_startup_until("node-a", &content, deadline, || false)
        .expect("bounded retry must succeed once the lock releases")
        .expect("the stop predicate never fires");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 2, .. }
    ));
    assert_eq!(published.version, 2);
    assert!(coord.publication_available());
    assert!(coord.publication_failure().is_none());
    releaser.join().expect("release on contention");
    handle.join().expect("write lock thread");
    coord.close().expect("close coordinator");
    assert_eq!(offline_publication_state(&path, PEER_A), (2, 1));
}

#[test]
fn startup_publish_until_stop_predicate_cancels_wait_under_writer_contention() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = coordinator(&path, PEER_A);
    let content = snapshot(vec![group(
        "g",
        "Group",
        Visibility::Shared,
        vec![tcp_entry("api", "API", "127.0.0.1:1001")],
    )]);
    let (outcome, _) = coord
        .publish_at_startup("node-a", &content)
        .expect("startup v1");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 1, .. }
    ));

    let observed = observe_publication_contention(&coord);
    let (held_rx, release_tx, handle) = spawn_write_lock(&path);
    await_write_lock(held_rx);
    let stop = Arc::new(AtomicBool::new(false));
    let stopper = {
        let stop = Arc::clone(&stop);
        thread::spawn(move || {
            observed
                .recv_timeout(Duration::from_secs(2))
                .expect("bounded retry observed writer contention");
            stop.store(true, Ordering::SeqCst);
        })
    };
    let deadline = Instant::now() + Duration::from_secs(3);
    let result = coord
        .publish_at_startup_until("node-a", &content, deadline, || stop.load(Ordering::SeqCst));
    assert!(
        matches!(result, Ok(None)),
        "stop must cancel the wait after the first contention failure: {result:?}"
    );
    stopper.join().expect("stopper thread");
    release_tx.send(()).expect("release external writer");
    handle.join().expect("write lock thread");

    // Cancellation left the durable version and row count unchanged.
    coord.close().expect("close coordinator");
    assert_eq!(offline_publication_state(&path, PEER_A), (1, 1));
}

#[test]
fn startup_publish_until_trigger_abort_is_not_retried() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = coordinator(&path, PEER_A);
    let content = snapshot(vec![group(
        "g",
        "Group",
        Visibility::Shared,
        vec![tcp_entry("api", "API", "127.0.0.1:1001")],
    )]);
    let (outcome, _) = coord
        .publish_at_startup("node-a", &content)
        .expect("startup v1");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 1, .. }
    ));

    let (injection, _) = open_database(&path).expect("open publication fault injector");
    injection
        .execute_batch(
            "CREATE TRIGGER fail_publication BEFORE INSERT ON local_directory_publications \
             BEGIN SELECT RAISE(ABORT, 'injected publication failure'); END;",
        )
        .expect("create failure trigger");
    let deadline = Instant::now() + Duration::from_secs(3);
    let started = Instant::now();
    let error = coord
        .publish_at_startup_until("node-a", &content, deadline, || false)
        .expect_err("trigger abort must fail the bounded startup publish");
    let elapsed = started.elapsed();
    assert!(
        matches!(error, DirectorySyncError::Sqlite(_)),
        "trigger abort is a SQLite failure: {error:?}"
    );
    assert!(
        !error.is_sqlite_contention(),
        "non-contention error must not be retried: {error:?}"
    );
    assert!(
        elapsed < Duration::from_millis(200),
        "must fail after a single attempt without retrying: {elapsed:?}"
    );
    assert!(!coord.publication_available());
    assert!(coord.publication_failure().is_some());
    assert_eq!(
        coord
            .local_publication()
            .expect("read version")
            .unwrap()
            .version,
        1
    );

    injection
        .execute_batch("DROP TRIGGER fail_publication;")
        .expect("drop failure trigger");
    drop(injection);
    let (outcome, _) = coord
        .publish_at_startup("node-a", &content)
        .expect("recovery publish");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 2, .. }
    ));
    assert!(coord.publication_available());
    assert!(coord.publication_failure().is_none());
}

#[test]
fn startup_publish_until_version_exhaustion_is_not_retried() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("sync.sqlite");
    let coord = coordinator(&path, PEER_A);
    let content = snapshot(vec![group(
        "g",
        "Group",
        Visibility::Shared,
        vec![tcp_entry("api", "API", "127.0.0.1:1001")],
    )]);
    let (outcome, _) = coord
        .publish_at_startup("node-a", &content)
        .expect("startup v1");
    assert!(matches!(
        outcome,
        PublishOutcome::Published { version: 1, .. }
    ));
    {
        let (connection, _) = open_database(&path).expect("open version fixture");
        connection
            .execute(
                "UPDATE local_directory_publications SET version = ?1 WHERE node_id = ?2",
                params![i64::MAX, PEER_A],
            )
            .expect("exhaust version");
    }

    let deadline = Instant::now() + Duration::from_secs(3);
    let started = Instant::now();
    let error = coord
        .publish_at_startup_until("node-a", &content, deadline, || false)
        .expect_err("exhausted version must fail without retrying");
    let elapsed = started.elapsed();
    assert!(
        matches!(error, DirectorySyncError::VersionExhausted { .. }),
        "unexpected error: {error:?}"
    );
    assert!(
        elapsed < Duration::from_millis(200),
        "must fail after a single attempt without retrying: {elapsed:?}"
    );
    assert!(!coord.publication_available());
    coord.close().expect("close coordinator");
    assert_eq!(offline_publication_state(&path, PEER_A), (i64::MAX, 1));
}
