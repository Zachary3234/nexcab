//! Source-specific commit fences and authorized snapshots in the live pool.

use super::*;
use crate::health::ReportOutcome;
use nexcab_protocol::message::{
    DirectoryEntry, DirectoryUpdate, EndpointType, HealthReport, ServiceHealth, ServiceStatus,
    ServiceSummary,
};

fn snapshot(peer: &str, grant: &str, version: u64) -> DirectoryUpdate {
    DirectoryUpdate {
        node_id: peer.to_owned(),
        node_name: "source".into(),
        version,
        grant_id: Some(grant.to_owned()),
        entries: vec![DirectoryEntry {
            service: ServiceSummary {
                entry_id: "api".into(),
                name: "API".into(),
                endpoint_type: EndpointType::HttpPath,
                endpoint: Some("/demo/".into()),
                group_id: "group".into(),
                group_name: "Group".into(),
            },
            status: ServiceStatus::Unknown,
            last_updated: 0,
        }],
    }
}

#[test]
fn another_source_remains_routable_during_commit_and_old_retirement() {
    let (_temp, mut runtime) = start_runtime();
    let database = Database::attached(&runtime.scheduler, Role::Sync);
    let directory = runtime.directory_sync();
    let health = runtime.health();
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    let first = "1".repeat(64);
    let second = "2".repeat(64);
    let replacement = "3".repeat(64);
    let bind = |peer: &str, grant: &str| {
        let mut connection = database.directory_write(false).unwrap();
        let tx = connection.begin_immediate().unwrap();
        tx.execute(
            "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id)
                    VALUES (?1, 'outbound', 'active', 1, ?2, 'op')
                    ON CONFLICT(peer, direction) DO UPDATE SET grant_id=excluded.grant_id,
                    state='active', epoch=relations.epoch + 1",
            [peer, grant],
        )
        .unwrap();
        tx.commit().unwrap();
    };
    for (peer, grant) in [(&a, &first), (&b, &second)] {
        bind(peer, grant);
        directory.on_session_ready(peer, 1);
        directory
            .apply_snapshot(peer, 1, grant, &snapshot(peer, grant, 1))
            .unwrap();
    }

    runtime.publish_directory_at_startup().unwrap();
    let inbound = "4".repeat(64);
    {
        let mut connection = database.directory_write(false).unwrap();
        let tx = connection.begin_immediate().unwrap();
        tx.execute(
            "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id)
                VALUES (?1, 'inbound', 'active', 1, ?2, 'incoming')",
            [&a, &inbound],
        )
        .unwrap();
        tx.commit().unwrap();
    }
    let slot = &runtime.scheduler.pool.as_ref().unwrap().writer;
    let (entered, held) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    slot.lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .commit_hook(Some(move || {
            entered.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(3)).is_err()
        }))
        .unwrap();
    thread::scope(|threads| {
        let writer =
            threads.spawn(|| directory.apply_push(&a, 1, &first, &snapshot(&a, &first, 2)));
        held.recv_timeout(Duration::from_secs(2)).unwrap();
        let (grant, projection, generation) = directory.outbound_projection(&b).unwrap();
        assert_eq!(grant.as_deref(), Some(second.as_str()));
        assert_eq!(projection.unwrap().version, 1);
        assert_eq!(generation, Some(1));
        assert!(directory.is_routable(&b).unwrap());
        assert_eq!(directory.projection(&a).unwrap().unwrap().version, 1);
        // A simultaneous pull in the opposite direction must still get a reply.
        let reply = directory.serve_directory_sync(&a, 1, &inbound);
        let status = directory.sync_status(&a);
        release.send(()).unwrap();
        assert_eq!(reply.unwrap().grant_id.as_deref(), Some(inbound.as_str()));
        let status = status.unwrap();
        assert_eq!(status.projection_version, Some(1));
        assert_eq!(status.state, crate::directory_sync::SyncState::Synced);
        writer.join().unwrap().unwrap();
    });
    slot.lock()
        .unwrap()
        .as_mut()
        .unwrap()
        .commit_hook(None::<fn() -> bool>)
        .unwrap();
    assert_eq!(directory.projection(&a).unwrap().unwrap().version, 2);

    let retired = runtime
        .nodes()
        .store()
        .lock()
        .unwrap()
        .unlink(&b, None, 1)
        .unwrap();
    assert_eq!(retired.len(), 1);
    assert!(!directory.is_routable(&b).unwrap());
    bind(&b, &replacement);
    directory
        .apply_snapshot(&b, 1, &replacement, &snapshot(&b, &replacement, 1))
        .unwrap();
    health.on_session_ready(&b, 1);
    let report = HealthReport {
        node_id: b.clone(),
        directory_version: 1,
        report_seq: Some(3),
        grant_id: Some(replacement.clone()),
        services: vec![ServiceHealth {
            entry_id: "api".into(),
            status: ServiceStatus::Healthy,
        }],
    };
    let observe = || {
        health
            .apply_report(&b, 1, Some(&replacement), &report, 5)
            .unwrap()
    };
    assert!(matches!(
        observe(),
        ReportOutcome::Applied { updated: 1, .. }
    ));
    directory.observe_outbound_revocation(&b, &retired[0].grant_id);
    health.retire_grant(&b, &retired[0].grant_id);
    assert_eq!(directory.outbound_projection(&b).unwrap().2, Some(1));
    assert!(matches!(
        observe(),
        ReportOutcome::Replay { last_seq: 3, .. }
    ));
    runtime.shutdown().unwrap();
}
