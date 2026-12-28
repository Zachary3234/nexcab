//! CAB-013 integration tests for display-only health reports and probes.

use std::path::Path;

use nexcab_daemon::directory_sync::{ApplyOutcome, DirectorySyncCoordinator};
use nexcab_daemon::health::{
    HEALTH_REPORT_TTL_MS, HealthCoordinator, HealthError, ProbeTracker, ReportOutcome,
};
use nexcab_protocol::message::{
    DirectoryEntry, DirectoryUpdate, EndpointType, HealthReport, ServiceHealth, ServiceStatus,
    ServiceSummary,
};
use rusqlite::{Connection, params};

const LOCAL: &str = "a3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567";
const PEER: &str = "b4e9d3e20123456789abcdef0123456789abcdef0123456789abcdef01234567";
const GRANT_1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const GRANT_2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

/// Ensures a complete v1 database exists at `path` before a coordinator or
/// health store opens it; opening requires an existing validated database.
fn ensure_database(path: &Path, node_id: &str) {
    if !path.exists() {
        nexcab_daemon::storage::create_database(path, node_id)
            .expect("create complete v1 database fixture");
    }
}

fn set_relation(path: &Path, peer: &str, direction: &str, state: &str, grant_id: &str) {
    let connection = Connection::open(path).expect("open db for relation");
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

fn directory_update(version: u64, grant: &str, entry_ids: &[&str]) -> DirectoryUpdate {
    DirectoryUpdate {
        node_id: PEER.to_owned(),
        node_name: "node-b".to_owned(),
        version,
        entries: entry_ids
            .iter()
            .map(|entry_id| DirectoryEntry {
                service: ServiceSummary {
                    entry_id: (*entry_id).to_owned(),
                    name: (*entry_id).to_owned(),
                    endpoint_type: EndpointType::TcpPort,
                    endpoint: None,
                    group_id: "g".to_owned(),
                    group_name: "Group".to_owned(),
                },
                status: ServiceStatus::Unknown,
                last_updated: 0,
            })
            .collect(),
        grant_id: Some(grant.to_owned()),
    }
}

fn report(version: u64, seq: u64, grant: &str, statuses: &[(&str, ServiceStatus)]) -> HealthReport {
    HealthReport {
        node_id: PEER.to_owned(),
        directory_version: version,
        services: statuses
            .iter()
            .map(|(entry_id, status)| ServiceHealth {
                entry_id: (*entry_id).to_owned(),
                status: *status,
            })
            .collect(),
        report_seq: Some(seq),
        grant_id: Some(grant.to_owned()),
    }
}

/// Sets up a consumer with one synced snapshot at `version` from `PEER`.
fn setup(
    path: &Path,
    generation: u64,
    version: u64,
) -> (DirectorySyncCoordinator, HealthCoordinator) {
    ensure_database(path, LOCAL);
    let directory = DirectorySyncCoordinator::open(path, LOCAL).expect("directory coordinator");
    set_relation(path, PEER, "outbound", "active", GRANT_1);
    directory.on_session_ready(PEER, generation);
    let outcome = directory
        .apply_snapshot(
            PEER,
            generation,
            GRANT_1,
            &directory_update(version, GRANT_1, &["api", "db"]),
        )
        .expect("apply snapshot");
    assert!(
        matches!(outcome, ApplyOutcome::Applied { .. }),
        "{outcome:?}"
    );
    let health = HealthCoordinator::open(path, LOCAL).expect("health coordinator");
    health.on_session_ready(PEER, generation);
    (directory, health)
}

#[test]
fn stale_version_report_is_ignored_and_does_not_change_health() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("health.sqlite");
    let (directory, health) = setup(&path, 3, 2);

    let applied = health
        .apply_report(
            PEER,
            3,
            Some(GRANT_1),
            &report(2, 1, GRANT_1, &[("api", ServiceStatus::Healthy)]),
            1_000,
        )
        .expect("current report");
    assert_eq!(
        applied,
        ReportOutcome::Applied {
            updated: 1,
            ignored_unknown: 0
        }
    );
    assert_eq!(
        health.view(PEER, "api", 1_000).expect("view").status,
        ServiceStatus::Healthy
    );

    let stale = health
        .apply_report(
            PEER,
            3,
            Some(GRANT_1),
            &report(1, 2, GRANT_1, &[("api", ServiceStatus::Unhealthy)]),
            2_000,
        )
        .expect("stale report accepted as ignored");
    assert_eq!(
        stale,
        ReportOutcome::StaleVersion {
            current: 2,
            reported: 1
        }
    );
    let view = health.view(PEER, "api", 2_000).expect("view");
    assert_eq!(view.status, ServiceStatus::Healthy);
    assert_eq!(view.observed_at_ms, 1_000);

    // Future version never overwrites health and signals a pull need.
    let future = health
        .apply_report(
            PEER,
            3,
            Some(GRANT_1),
            &report(9, 3, GRANT_1, &[("api", ServiceStatus::Unhealthy)]),
            3_000,
        )
        .expect("future report accepted as signal");
    assert_eq!(
        future,
        ReportOutcome::FutureVersion {
            current: 2,
            reported: 9
        }
    );
    assert_eq!(
        health.view(PEER, "api", 3_000).expect("view").status,
        ServiceStatus::Healthy
    );

    // Health never changes the directory version.
    assert_eq!(
        directory
            .projection(PEER)
            .expect("projection")
            .expect("some")
            .version,
        2
    );
}

#[test]
fn duplicate_or_out_of_order_report_does_not_refresh_ttl() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("health.sqlite");
    let (_directory, health) = setup(&path, 4, 1);

    health
        .apply_report(
            PEER,
            4,
            Some(GRANT_1),
            &report(1, 5, GRANT_1, &[("api", ServiceStatus::Healthy)]),
            1_000,
        )
        .expect("first report");

    let replay = health
        .apply_report(
            PEER,
            4,
            Some(GRANT_1),
            &report(1, 5, GRANT_1, &[("api", ServiceStatus::Healthy)]),
            50_000,
        )
        .expect("replay");
    assert_eq!(
        replay,
        ReportOutcome::Replay {
            last_seq: 5,
            reported: 5
        }
    );
    let out_of_order = health
        .apply_report(
            PEER,
            4,
            Some(GRANT_1),
            &report(1, 4, GRANT_1, &[("api", ServiceStatus::Unhealthy)]),
            50_000,
        )
        .expect("out of order");
    assert_eq!(
        out_of_order,
        ReportOutcome::Replay {
            last_seq: 5,
            reported: 4
        }
    );

    let view = health.view(PEER, "api", 50_000).expect("view");
    assert_eq!(view.observed_at_ms, 1_000, "replay must not refresh time");
    assert_eq!(view.status, ServiceStatus::Healthy);
    // Past the TTL measured from the accepted report at t=1000.
    let expired = health
        .view(PEER, "api", 1_000 + HEALTH_REPORT_TTL_MS + 1)
        .expect("view");
    assert_eq!(expired.status, ServiceStatus::Unknown);
    assert_eq!(expired.last_status, ServiceStatus::Healthy);
    assert_eq!(expired.observed_at_ms, 1_000);

    // A strictly higher sequence after expiry restores the reported status.
    health
        .apply_report(
            PEER,
            4,
            Some(GRANT_1),
            &report(1, 6, GRANT_1, &[("api", ServiceStatus::Healthy)]),
            1_000 + HEALTH_REPORT_TTL_MS + 5,
        )
        .expect("new report");
    assert_eq!(
        health
            .view(PEER, "api", 1_000 + HEALTH_REPORT_TTL_MS + 5)
            .expect("view")
            .status,
        ServiceStatus::Healthy
    );
}

#[test]
fn report_expiry_shows_unknown_with_last_result_and_keeps_generation() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("health.sqlite");
    let (_directory, health) = setup(&path, 2, 1);

    health
        .apply_report(
            PEER,
            2,
            Some(GRANT_1),
            &report(1, 1, GRANT_1, &[("api", ServiceStatus::Unhealthy)]),
            10_000,
        )
        .expect("report");

    let fresh = health
        .view(PEER, "api", 10_000 + HEALTH_REPORT_TTL_MS)
        .expect("view");
    assert_eq!(fresh.status, ServiceStatus::Unhealthy);

    let expired = health
        .view(PEER, "api", 10_000 + HEALTH_REPORT_TTL_MS + 1)
        .expect("view");
    assert_eq!(expired.status, ServiceStatus::Unknown);
    assert_eq!(expired.last_status, ServiceStatus::Unhealthy);
    assert_eq!(expired.observed_at_ms, 10_000);
    assert_eq!(expired.generation, 2);
}

#[test]
fn session_rebuild_clears_health_and_rejects_late_old_generation_report() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("health.sqlite");
    let (_directory, health) = setup(&path, 5, 1);

    health
        .apply_report(
            PEER,
            5,
            Some(GRANT_1),
            &report(1, 1, GRANT_1, &[("api", ServiceStatus::Healthy)]),
            1_000,
        )
        .expect("report on generation 5");
    assert_eq!(health.views(PEER, 1_000).len(), 1);

    // Reconnect: generation 6 at the same directory version clears health.
    health.on_session_ready(PEER, 6);
    assert!(
        health.views(PEER, 1_000).is_empty(),
        "reconnect must clear health even at an equal directory version"
    );

    // A report that belonged to the old generation arrives late.
    let late = health.apply_report(
        PEER,
        5,
        Some(GRANT_1),
        &report(1, 2, GRANT_1, &[("api", ServiceStatus::Unhealthy)]),
        2_000,
    );
    assert!(
        matches!(
            late,
            Err(HealthError::GenerationMismatch { expected: 6, .. })
        ),
        "late old-generation report must be rejected, got {late:?}"
    );
    assert!(
        health.views(PEER, 2_000).is_empty(),
        "late old-generation report must not repopulate health"
    );

    // The new generation can rebind health at the same directory version even
    // with a sequence number that was already used by the old generation.
    let rebound = health
        .apply_report(
            PEER,
            6,
            Some(GRANT_1),
            &report(1, 1, GRANT_1, &[("api", ServiceStatus::Healthy)]),
            3_000,
        )
        .expect("rebind on new generation");
    assert_eq!(
        rebound,
        ReportOutcome::Applied {
            updated: 1,
            ignored_unknown: 0
        }
    );
    let view = health.view(PEER, "api", 3_000).expect("view");
    assert_eq!(view.generation, 6);
    assert_eq!(view.status, ServiceStatus::Healthy);

    // Closing the new generation clears health and rejects any report.
    health.on_session_closed(PEER, 6);
    assert!(health.views(PEER, 3_000).is_empty());
    let closed = health.apply_report(
        PEER,
        6,
        Some(GRANT_1),
        &report(1, 2, GRANT_1, &[("api", ServiceStatus::Healthy)]),
        4_000,
    );
    assert!(
        matches!(closed, Err(HealthError::NotReady { .. })),
        "{closed:?}"
    );
}

#[test]
fn unknown_entry_is_ignored_and_unauthorised_grant_is_rejected() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("health.sqlite");
    let (_directory, health) = setup(&path, 1, 1);

    let outcome = health
        .apply_report(
            PEER,
            1,
            Some(GRANT_1),
            &report(
                1,
                1,
                GRANT_1,
                &[
                    ("api", ServiceStatus::Healthy),
                    ("ghost", ServiceStatus::Unhealthy),
                ],
            ),
            1_000,
        )
        .expect("report");
    assert_eq!(
        outcome,
        ReportOutcome::Applied {
            updated: 1,
            ignored_unknown: 1
        }
    );
    assert!(health.view(PEER, "ghost", 1_000).is_none());
    assert_eq!(health.views(PEER, 1_000).len(), 1);

    let wrong_grant = health.apply_report(
        PEER,
        1,
        Some(GRANT_2),
        &report(1, 2, GRANT_2, &[("api", ServiceStatus::Unhealthy)]),
        2_000,
    );
    assert!(
        matches!(wrong_grant, Err(HealthError::GrantMismatch { .. })),
        "{wrong_grant:?}"
    );

    // Revoked edge: no active outbound grant authorises health reports.
    set_relation(&path, PEER, "outbound", "revoked", GRANT_1);
    let revoked = health.apply_report(
        PEER,
        1,
        Some(GRANT_1),
        &report(1, 3, GRANT_1, &[("api", ServiceStatus::Unhealthy)]),
        2_000,
    );
    assert!(
        matches!(revoked, Err(HealthError::Unauthorized { .. })),
        "{revoked:?}"
    );

    // Re-authorized with a new grant: an old-grant late report is rejected.
    set_relation(&path, PEER, "outbound", "active", GRANT_2);
    let old_grant = health.apply_report(
        PEER,
        1,
        Some(GRANT_1),
        &report(1, 4, GRANT_1, &[("api", ServiceStatus::Unhealthy)]),
        2_000,
    );
    assert!(
        matches!(old_grant, Err(HealthError::GrantMismatch { .. })),
        "{old_grant:?}"
    );
}

#[test]
fn probe_timeout_failures_and_recovery_update_display_status() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("health.sqlite");
    let (_directory, health) = setup(&path, 1, 1);

    let mut tracker = ProbeTracker::default();
    // No probe recorded yet: unknown, not healthy.
    let unknown = tracker.report(LOCAL, 1, Some(GRANT_1.to_owned()), 1);
    assert!(unknown.services.is_empty());
    assert_eq!(
        nexcab_daemon::health::ProbeState::default().service_status(),
        ServiceStatus::Unknown
    );

    // First two probe timeouts stay unknown (degraded, below threshold).
    tracker.record("api", false, 1_000);
    tracker.record("db", true, 1_000);
    tracker.record("api", false, 2_000);
    assert_eq!(
        tracker.get("api").expect("api").status(),
        nexcab_daemon::health::ProbeStatus::Degraded
    );

    // Third consecutive failure marks unhealthy.
    tracker.record("api", false, 3_000);
    let mut probe_report = tracker.report(LOCAL, 1, Some(GRANT_1.to_owned()), 1);
    probe_report.node_id = PEER.to_owned();
    // Apply the same statuses directly to verify display mapping.
    let outcome = health
        .apply_report(
            PEER,
            1,
            Some(GRANT_1),
            &report(
                1,
                1,
                GRANT_1,
                &[
                    ("api", tracker.get("api").expect("api").service_status()),
                    ("db", tracker.get("db").expect("db").service_status()),
                ],
            ),
            3_000,
        )
        .expect("report");
    assert_eq!(
        outcome,
        ReportOutcome::Applied {
            updated: 2,
            ignored_unknown: 0
        }
    );
    assert_eq!(
        health.view(PEER, "api", 3_000).expect("api").status,
        ServiceStatus::Unhealthy
    );
    assert_eq!(
        health.view(PEER, "db", 3_000).expect("db").status,
        ServiceStatus::Healthy
    );

    // Recovery: one successful probe resets failures and shows healthy.
    tracker.record("api", true, 4_000);
    assert_eq!(tracker.get("api").expect("api").consecutive_failures(), 0);
    assert_eq!(
        tracker.get("api").expect("api").service_status(),
        ServiceStatus::Healthy
    );
    health
        .apply_report(
            PEER,
            1,
            Some(GRANT_1),
            &report(
                1,
                2,
                GRANT_1,
                &[
                    ("api", tracker.get("api").expect("api").service_status()),
                    ("db", tracker.get("db").expect("db").service_status()),
                ],
            ),
            4_000,
        )
        .expect("recovery report");
    assert_eq!(
        health.view(PEER, "api", 4_000).expect("api").status,
        ServiceStatus::Healthy
    );

    // Probe health changes never increment the directory version.
    let directory = DirectorySyncCoordinator::open(&path, LOCAL).expect("directory");
    assert_eq!(
        directory
            .projection(PEER)
            .expect("projection")
            .expect("some")
            .version,
        1
    );
}

#[tokio::test]
async fn active_probe_covers_http_tcp_success_failure_and_timeout() {
    use nexcab_core::HealthCheck;
    use nexcab_daemon::health::probe_target;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    // HTTP 200 server.
    let ok_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let ok_addr = ok_listener.local_addr().expect("addr");
    let ok_server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = ok_listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 256];
                let _ = stream.read(&mut buffer).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });

    // HTTP 500 server.
    let fail_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let fail_addr = fail_listener.local_addr().expect("addr");
    let fail_server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = fail_listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 256];
                let _ = stream.read(&mut buffer).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });

    // Server that accepts and never answers: probe must time out.
    let silent_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let silent_addr = silent_listener.local_addr().expect("addr");
    let silent_server = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let Ok((stream, _)) = silent_listener.accept().await else {
                return;
            };
            held.push(stream);
        }
    });

    // TCP payload server answering with a banner-like line.
    let tcp_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let tcp_addr = tcp_listener.local_addr().expect("addr");
    let tcp_server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = tcp_listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 64];
                let _ = stream.read(&mut buffer).await;
                let _ = stream.write_all(b"SSH-2.0-probe\r\n").await;
            });
        }
    });

    let timeout = Duration::from_millis(200);
    // TCP/plain probes never enter the trust loader; the pool is only
    // required by the shared probe API.
    let trust = nexcab_gateway::TrustLoader::new();
    assert!(
        probe_target(
            "127.0.0.1",
            ok_addr.port(),
            false,
            &HealthCheck::Http {
                path: "/health".to_owned()
            },
            timeout,
            &trust
        )
        .await
    );
    assert!(
        !probe_target(
            "127.0.0.1",
            fail_addr.port(),
            false,
            &HealthCheck::Http {
                path: "/health".to_owned()
            },
            timeout,
            &trust
        )
        .await
    );
    assert!(
        !probe_target(
            "127.0.0.1",
            silent_addr.port(),
            false,
            &HealthCheck::Http {
                path: "/health".to_owned()
            },
            timeout,
            &trust
        )
        .await,
        "hanging HTTP probe must fail on timeout"
    );
    assert!(
        probe_target(
            "127.0.0.1",
            1,
            false,
            &HealthCheck::Tcp {
                port: tcp_addr.port(),
                payload: Some("probe\r\n".to_owned())
            },
            timeout,
            &trust
        )
        .await,
        "TCP connect plus payload response must succeed"
    );
    assert!(
        probe_target(
            "127.0.0.1",
            1,
            false,
            &HealthCheck::Tcp {
                port: tcp_addr.port(),
                payload: None
            },
            timeout,
            &trust
        )
        .await
    );
    assert!(
        !probe_target(
            "127.0.0.1",
            1,
            false,
            &HealthCheck::Tcp {
                port: silent_addr.port(),
                payload: Some("probe\r\n".to_owned())
            },
            timeout,
            &trust
        )
        .await,
        "TCP payload probe without response must fail on timeout"
    );
    // Closed port: connect refusal fails immediately.
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let closed_port = closed_listener.local_addr().expect("addr").port();
    drop(closed_listener);
    assert!(
        !probe_target(
            "127.0.0.1",
            closed_port,
            false,
            &HealthCheck::Tcp {
                port: closed_port,
                payload: None
            },
            timeout,
            &trust
        )
        .await
    );

    ok_server.abort();
    fail_server.abort();
    silent_server.abort();
    tcp_server.abort();
}

// ---------------------------------------------------------------------------
// HTTPS probe tests run in isolated child processes (P0-2): the parent
// provisions a `tempfile` trust bundle and re-execs this test binary so
// `SSL_CERT_FILE` is set only inside the child, never through an in-process
// `env::set_var` that would race the multithreaded test harness.
// ---------------------------------------------------------------------------

use std::time::{Duration, Instant};

const PROBE_CHILD_ENV: &str = "NEXCAB_P5_PROBE_CHILD";
const PROBE_SCENARIO_ENV: &str = "NEXCAB_P5_PROBE_SCENARIO";
const PROBE_SCENARIO_OK: &str = "NEXCAB_P5_PROBE_SCENARIO_OK ";
const PROBE_CHILD_TIMEOUT: Duration = Duration::from_secs(120);

/// A generated test CA with its signing issuer and PEM form.
struct ProbeCa {
    pem: String,
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
}

fn new_probe_ca(label: &str) -> ProbeCa {
    use rcgen::{
        BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose,
        date_time_ymd,
    };
    let mut params =
        CertificateParams::new(Vec::<String>::default()).expect("empty SAN list is valid");
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params.distinguished_name.push(DnType::CommonName, label);
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params.key_usages.push(KeyUsagePurpose::KeyCertSign);
    params.key_usages.push(KeyUsagePurpose::CrlSign);
    params.not_before = date_time_ymd(2020, 1, 1);
    params.not_after = date_time_ymd(4096, 1, 1);
    let key = KeyPair::generate().expect("CA key");
    let cert = params.self_signed(&key).expect("CA self-sign");
    ProbeCa {
        pem: cert.pem(),
        issuer: Issuer::new(params, key),
    }
}

/// Server leaf certificate variants for probe fixtures.
#[derive(Clone, Copy)]
enum ProbeLeaf {
    /// SAN dns=localhost, valid, signed by the fixture CA.
    Trusted,
    /// SAN dns=wrong.test while the probe dials `localhost`.
    WrongName,
    /// SAN dns=localhost but expired in 2021.
    Expired,
    /// SAN dns=localhost, valid, but signed by a second CA outside the
    /// trust bundle.
    OtherCa,
}

fn sign_probe_leaf(
    leaf: ProbeLeaf,
    ca: &ProbeCa,
    other: Option<&ProbeCa>,
) -> (
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    use rcgen::{
        CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyUsagePurpose, SanType, date_time_ymd,
    };
    let mut params = CertificateParams::new(Vec::<String>::default()).expect("valid");
    params
        .distinguished_name
        .push(DnType::CommonName, "nexcab-probe-https-leaf");
    params.use_authority_key_identifier_extension = true;
    params.key_usages.push(KeyUsagePurpose::DigitalSignature);
    params
        .extended_key_usages
        .push(ExtendedKeyUsagePurpose::ServerAuth);
    match leaf {
        ProbeLeaf::Trusted | ProbeLeaf::Expired | ProbeLeaf::OtherCa => {
            params
                .subject_alt_names
                .push(SanType::DnsName("localhost".try_into().unwrap()));
        }
        ProbeLeaf::WrongName => {
            params
                .subject_alt_names
                .push(SanType::DnsName("wrong.test".try_into().unwrap()));
        }
    }
    match leaf {
        ProbeLeaf::Expired => {
            params.not_before = date_time_ymd(2020, 1, 1);
            params.not_after = date_time_ymd(2021, 1, 1);
        }
        _ => {
            params.not_before = date_time_ymd(2020, 1, 1);
            params.not_after = date_time_ymd(4096, 1, 1);
        }
    }
    let key = rcgen::KeyPair::generate().expect("leaf key");
    let issuer = match leaf {
        ProbeLeaf::OtherCa => &other.expect("second CA for OtherCa leaf").issuer,
        _ => &ca.issuer,
    };
    let cert = params.signed_by(&key, issuer).expect("leaf signing");
    (
        vec![rustls::pki_types::CertificateDer::from(cert.der().to_vec())],
        rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).expect("pkcs8 leaf key"),
    )
}

/// A TLS upstream fixture on localhost:0 answering `status_line` with an
/// empty body to any request, offering the standard `http/1.1` ALPN protocol.
struct ProbeTlsFixture {
    port: u16,
    shutdown: tokio::sync::watch::Sender<bool>,
    handle: Option<tokio::task::JoinHandle<()>>,
}

impl Drop for ProbeTlsFixture {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        if let Some(handle) = self.handle.take() {
            handle.abort();
        }
    }
}

async fn start_probe_tls_fixture(
    status_line: &'static str,
    leaf: ProbeLeaf,
    ca: &ProbeCa,
    other: Option<&ProbeCa>,
) -> ProbeTlsFixture {
    use rustls::crypto::aws_lc_rs;
    use rustls::server::ServerConfig;
    use tokio_rustls::TlsAcceptor;

    let (chain, private_key) = sign_probe_leaf(leaf, ca, other);
    let provider = std::sync::Arc::new(aws_lc_rs::default_provider());
    let mut server = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("safe protocol versions")
        .with_no_client_auth()
        .with_single_cert(chain, private_key)
        .expect("server config");
    server.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = TlsAcceptor::from(std::sync::Arc::new(server));
    let listener = tokio::net::TcpListener::bind("localhost:0")
        .await
        .expect("bind probe TLS upstream");
    let port = listener.local_addr().expect("probe addr").port();
    let (shutdown, mut shutdown_rx) = tokio::sync::watch::channel(false);
    let handle = tokio::spawn(async move {
        let response = format!("{status_line}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        loop {
            if *shutdown_rx.borrow() {
                break;
            }
            let incoming = tokio::select! {
                biased;
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                    continue;
                }
                accepted = listener.accept() => match accepted {
                    Ok((stream, _)) => stream,
                    Err(_) => break,
                },
            };
            let Ok(mut tls) = acceptor.accept(incoming).await else {
                continue;
            };
            // Drain the request head so the client write is not lost.
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && head.len() < 8192 {
                match tls.read(&mut byte).await {
                    Ok(0) | Err(_) => break,
                    Ok(_) => head.push(byte[0]),
                }
            }
            let _ = tls.write_all(response.as_bytes()).await;
            let _ = tls.shutdown().await;
        }
    });
    ProbeTlsFixture {
        port,
        shutdown,
        handle: Some(handle),
    }
}

/// Runs one probe scenario in an isolated child process of this test binary.
///
/// The parent creates a temporary directory (removed on drop), points
/// `SSL_CERT_FILE` at a bundle path inside it, clears any inherited
/// `SSL_CERT_DIR` and re-execs this binary with `--exact` on the child
/// scenario entry. The child runs the real production probe path and prints
/// a completion marker; any assertion failure inside the child fails the
/// child process and therefore this parent test.
fn run_probe_child(scenario: &str) {
    let temp = tempfile::Builder::new()
        .prefix("nexcab-p5-probe-")
        .tempdir()
        .expect("child trust temp dir");
    let bundle = temp.path().join("ca.pem");
    let exe = std::env::current_exe().expect("current exe");
    let mut child: std::process::Child = std::process::Command::new(exe)
        .args([
            "--exact",
            "--nocapture",
            "--test-threads=1",
            "https_probe_child_scenario",
        ])
        .env(PROBE_CHILD_ENV, "1")
        .env(PROBE_SCENARIO_ENV, scenario)
        .env("SSL_CERT_FILE", &bundle)
        .env_remove("SSL_CERT_DIR")
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn probe child");
    use std::io::Read;
    let stdout_pipe = child.stdout.take().expect("child stdout pipe");
    let stderr_pipe = child.stderr.take().expect("child stderr pipe");
    let reader = std::thread::spawn(move || {
        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let _ = stdout_pipe.take(1 << 20).read_to_end(&mut stdout);
        let _ = stderr_pipe.take(1 << 20).read_to_end(&mut stderr);
        (stdout, stderr)
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {}
            Err(error) => panic!("failed to poll probe child: {error}"),
        }
        if started.elapsed() >= PROBE_CHILD_TIMEOUT {
            let _ = child.kill();
            let _ = child.wait();
            panic!("probe child exceeded the {PROBE_CHILD_TIMEOUT:?} bounded wait");
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let (stdout, stderr) = reader.join().expect("child pipe reader thread");
    drop(temp);
    let stdout = String::from_utf8_lossy(&stdout);
    let stderr = String::from_utf8_lossy(&stderr);
    assert!(
        status.success(),
        "probe child scenario {scenario} failed (exit {:?}):\n--- stderr ---\n{stderr}",
        status.code()
    );
    assert!(
        stdout.contains(&format!("{PROBE_SCENARIO_OK}{scenario}")),
        "probe child scenario {scenario} did not run to completion:\n{stdout}\n{stderr}"
    );
}

/// The bundle path the parent provisioned for this child.
fn probe_bundle_path() -> std::path::PathBuf {
    std::env::var("SSL_CERT_FILE")
        .expect("child SSL_CERT_FILE")
        .into()
}

fn write_probe_bundle(contents: &str) {
    std::fs::write(probe_bundle_path(), contents).expect("write trust bundle");
}

/// The child scenario entry: runs only inside the isolated child process and
/// prints a completion marker. In the parent harness run this test is inert.
#[tokio::test]
async fn https_probe_child_scenario() {
    let Some(scenario) = std::env::var(PROBE_SCENARIO_ENV).ok() else {
        // Parent harness process: the real cases run in isolated children.
        return;
    };
    assert_eq!(
        std::env::var(PROBE_CHILD_ENV).as_deref(),
        Ok("1"),
        "scenario environment must only be seen by the child"
    );
    run_probe_child_scenario(&scenario).await;
    println!("{PROBE_SCENARIO_OK}{scenario}");
}

async fn run_probe_child_scenario(scenario: &str) {
    use nexcab_core::{HealthCheck, ServiceEntry, ServiceGroup, Upstream, Visibility};
    use nexcab_daemon::health::{HealthCoordinator, probe_snapshot, probe_target};
    use std::sync::Arc;

    let timeout = Duration::from_secs(2);
    let check = HealthCheck::Http {
        path: "/health".to_owned(),
    };
    let trust = Arc::new(nexcab_gateway::TrustLoader::new());
    let snapshot_for = |port: u16| {
        nexcab_core::RouteSnapshot::build(
            1,
            vec![ServiceGroup {
                group_id: "g".to_owned(),
                name: "Group".to_owned(),
                visibility: Visibility::Shared,
                enabled: true,
                health_check: None,
                entries: vec![ServiceEntry {
                    entry_id: "secure".to_owned(),
                    name: "secure".to_owned(),
                    endpoint_type: nexcab_core::EndpointType::HttpPath,
                    endpoint: Some("/secure/".to_owned()),
                    upstream: Upstream::parse(
                        &format!("https://localhost:{port}/"),
                        nexcab_core::EndpointType::HttpPath,
                        "secure",
                    )
                    .expect("https upstream"),
                    visibility: None,
                    auth: false,
                    health_check: Some(HealthCheck::Http {
                        path: "/health".to_owned(),
                    }),
                    ws: None,
                }],
            }],
        )
        .expect("snapshot")
    };
    let open_health = || {
        let temp = tempfile::tempdir().expect("temp");
        let path = temp.path().join("health.sqlite");
        ensure_database(&path, LOCAL);
        let health = Arc::new(HealthCoordinator::open(&path, LOCAL).expect("open"));
        (temp, health)
    };

    match scenario {
        "trusted-ok" => {
            let ca = new_probe_ca("nexcab-probe-https-test-ca");
            write_probe_bundle(&ca.pem);
            let fixture =
                start_probe_tls_fixture("HTTP/1.1 200 OK", ProbeLeaf::Trusted, &ca, None).await;
            assert!(
                probe_target("localhost", fixture.port, true, &check, timeout, &trust).await,
                "trusted HTTPS probe must succeed"
            );
            let (_temp, health) = open_health();
            probe_snapshot(&health, &snapshot_for(fixture.port), timeout).await;
            assert_eq!(
                health.local_service_status("secure"),
                ServiceStatus::Healthy,
                "HTTPS entry probe round must record healthy through the gateway dial"
            );
        }
        "unknown-ca" => {
            let ca = new_probe_ca("nexcab-probe-https-test-ca");
            write_probe_bundle(&ca.pem);
            let other = new_probe_ca("nexcab-probe-https-test-ca-b");
            let fixture =
                start_probe_tls_fixture("HTTP/1.1 200 OK", ProbeLeaf::OtherCa, &ca, Some(&other))
                    .await;
            assert!(
                !probe_target("localhost", fixture.port, true, &check, timeout, &trust).await,
                "untrusted CA HTTPS probe must fail"
            );
        }
        "expired" => {
            let ca = new_probe_ca("nexcab-probe-https-test-ca");
            write_probe_bundle(&ca.pem);
            let fixture =
                start_probe_tls_fixture("HTTP/1.1 200 OK", ProbeLeaf::Expired, &ca, None).await;
            assert!(
                !probe_target("localhost", fixture.port, true, &check, timeout, &trust).await,
                "expired certificate HTTPS probe must fail"
            );
        }
        "wrong-name" => {
            let ca = new_probe_ca("nexcab-probe-https-test-ca");
            write_probe_bundle(&ca.pem);
            let fixture =
                start_probe_tls_fixture("HTTP/1.1 200 OK", ProbeLeaf::WrongName, &ca, None).await;
            assert!(
                !probe_target("localhost", fixture.port, true, &check, timeout, &trust).await,
                "wrong-name HTTPS probe must fail"
            );
        }
        "error-status" => {
            let ca = new_probe_ca("nexcab-probe-https-test-ca");
            write_probe_bundle(&ca.pem);
            let fixture =
                start_probe_tls_fixture("HTTP/1.1 500 X", ProbeLeaf::Trusted, &ca, None).await;
            assert!(
                !probe_target("localhost", fixture.port, true, &check, timeout, &trust).await,
                "500 HTTPS probe must fail"
            );
        }
        "handshake-stall" => {
            let ca = new_probe_ca("nexcab-probe-https-test-ca");
            write_probe_bundle(&ca.pem);
            // Accept TCP and never send a TLS byte: the probe must fail on
            // its own bounded timeout, not hang.
            let listener = tokio::net::TcpListener::bind("localhost:0")
                .await
                .expect("bind stall listener");
            let port = listener.local_addr().expect("stall addr").port();
            let held = Arc::new(std::sync::Mutex::new(Vec::<tokio::net::TcpStream>::new()));
            let held_slot = Arc::clone(&held);
            let acceptor = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        return;
                    };
                    held_slot.lock().expect("held streams").push(stream);
                }
            });
            assert!(
                !probe_target(
                    "127.0.0.1",
                    port,
                    true,
                    &check,
                    Duration::from_millis(400),
                    &trust
                )
                .await,
                "stalled TLS handshake probe must fail on its bounded timeout"
            );
            acceptor.abort();
        }
        "root-load-failure" => {
            // Empty trust bundle: no usable roots, the probe fails closed.
            write_probe_bundle("");
            let ca = new_probe_ca("nexcab-probe-https-test-ca");
            let fixture =
                start_probe_tls_fixture("HTTP/1.1 200 OK", ProbeLeaf::Trusted, &ca, None).await;
            assert!(
                !probe_target("localhost", fixture.port, true, &check, timeout, &trust).await,
                "empty trust root probe must fail closed"
            );
        }
        "health-state-rules" => {
            let ca = new_probe_ca("nexcab-probe-https-test-ca");
            write_probe_bundle(&ca.pem);
            let other = new_probe_ca("nexcab-probe-https-test-ca-b");
            let untrusted =
                start_probe_tls_fixture("HTTP/1.1 200 OK", ProbeLeaf::OtherCa, &ca, Some(&other))
                    .await;
            let trusted =
                start_probe_tls_fixture("HTTP/1.1 200 OK", ProbeLeaf::Trusted, &ca, None).await;
            let (_temp, health) = open_health();
            // Three failing rounds mark the entry unhealthy.
            for _ in 0..3 {
                probe_snapshot(&health, &snapshot_for(untrusted.port), timeout).await;
            }
            assert_eq!(
                health.local_service_status("secure"),
                ServiceStatus::Unhealthy,
                "three failed HTTPS rounds must mark the entry unhealthy"
            );
            // A succeeding round recovers the entry.
            probe_snapshot(&health, &snapshot_for(trusted.port), timeout).await;
            assert_eq!(
                health.local_service_status("secure"),
                ServiceStatus::Healthy,
                "a successful HTTPS round must recover the entry"
            );
            // Health state never intercepts business routing: with the same
            // (now healthy) registration the gateway still forwards, and an
            // unhealthy display state would not block it either.
            health.record_probe("secure", false, 1_000);
            health.record_probe("secure", false, 2_000);
            health.record_probe("secure", false, 3_000);
            assert_eq!(
                health.local_service_status("secure"),
                ServiceStatus::Unhealthy
            );
            let server = Arc::new(nexcab_gateway::GatewayServer::new(Arc::new(
                ProbeSnapshotSource {
                    snapshot: std::sync::Mutex::new(Arc::new(snapshot_for(trusted.port))),
                },
            )));
            let gateway_listener = tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .expect("bind probe gateway");
            let gateway_addr = gateway_listener.local_addr().expect("probe gateway addr");
            let (shutdown, shutdown_rx) = tokio::sync::watch::channel(false);
            let gateway_task = tokio::spawn(async move {
                let _ = server.serve_listener(gateway_listener, shutdown_rx).await;
            });
            let mut client = tokio::net::TcpStream::connect(gateway_addr)
                .await
                .expect("connect probe gateway");
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            client
                .write_all(
                    b"GET /api/secure/ping HTTP/1.1\r\nHost: gateway.test\r\nConnection: close\r\n\r\n",
                )
                .await
                .expect("write probe gateway request");
            let mut raw = Vec::new();
            client
                .read_to_end(&mut raw)
                .await
                .expect("read probe gateway response");
            let head = String::from_utf8_lossy(&raw).into_owned();
            let status = head
                .lines()
                .next()
                .and_then(|line| line.split(' ').nth(1))
                .and_then(|code| code.parse().ok())
                .unwrap_or(0);
            assert_eq!(
                status, 200,
                "business routing must not be intercepted by health state"
            );
            shutdown.send(true).ok();
            let _ = gateway_task.await;
        }
        other => panic!("unknown probe child scenario: {other}"),
    }
}

/// Snapshot source for the probe routing-not-intercepted check.
struct ProbeSnapshotSource {
    snapshot: std::sync::Mutex<std::sync::Arc<nexcab_core::RouteSnapshot>>,
}

impl nexcab_gateway::SnapshotProvider for ProbeSnapshotSource {
    fn snapshot(&self) -> std::sync::Arc<nexcab_core::RouteSnapshot> {
        std::sync::Arc::clone(&self.snapshot.lock().expect("snapshot"))
    }
}

// ---------------------------------------------------------------------------
// Parent-side cases: each runs its scenario in an isolated child process.
// ---------------------------------------------------------------------------

/// The HTTP probe for an `https://` entry dials through the gateway HTTPS
/// transport: a trusted TLS upstream reports healthy through a probe round.
#[tokio::test]
async fn https_probe_trusted_upstream_reports_healthy() {
    run_probe_child("trusted-ok");
}

/// An upstream whose CA is outside the trust store fails the probe.
#[tokio::test]
async fn https_probe_unknown_ca_fails() {
    run_probe_child("unknown-ca");
}

/// An expired certificate fails the probe.
#[tokio::test]
async fn https_probe_expired_certificate_fails() {
    run_probe_child("expired");
}

/// A wrong-name certificate fails the probe.
#[tokio::test]
async fn https_probe_wrong_name_fails() {
    run_probe_child("wrong-name");
}

/// A 500 response is not a healthy probe outcome.
#[tokio::test]
async fn https_probe_error_status_fails() {
    run_probe_child("error-status");
}

/// A stalled TLS handshake fails the probe on its bounded timeout.
#[tokio::test]
async fn https_probe_handshake_stall_fails_on_timeout() {
    run_probe_child("handshake-stall");
}

/// An empty trust root fails the probe closed.
#[tokio::test]
async fn https_probe_empty_trust_root_fails_closed() {
    run_probe_child("root-load-failure");
}

/// Probe rounds follow the existing health-state rules and business routing
/// is never intercepted by health state.
#[tokio::test]
async fn https_probe_health_state_rules_and_routing_not_intercepted() {
    run_probe_child("health-state-rules");
}

#[tokio::test]
async fn probe_snapshot_marks_unhealthy_after_three_failures_and_recovers() {
    use nexcab_core::{HealthCheck, ServiceEntry, ServiceGroup, Upstream};
    use nexcab_daemon::health::probe_snapshot;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buffer = [0u8; 256];
                let _ = stream.read(&mut buffer).await;
                let _ = stream
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                    .await;
            });
        }
    });

    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("health.sqlite");
    ensure_database(&path, LOCAL);
    let health = std::sync::Arc::new(HealthCoordinator::open(&path, LOCAL).expect("open"));
    let closed_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let dead_port = closed_listener.local_addr().expect("addr").port();
    drop(closed_listener);
    let _ = &health;

    let entry = |entry_id: &str, port: u16, check: Option<HealthCheck>| ServiceEntry {
        ws: None,
        entry_id: entry_id.to_owned(),
        name: entry_id.to_owned(),
        endpoint_type: nexcab_core::EndpointType::HttpPath,
        endpoint: Some(format!("/{entry_id}/")),
        upstream: Upstream::parse(
            &format!("127.0.0.1:{port}"),
            nexcab_core::EndpointType::HttpPath,
            entry_id,
        )
        .expect("upstream"),
        visibility: None,
        auth: false,
        health_check: check,
    };
    let snapshot = nexcab_core::RouteSnapshot::build(
        1,
        vec![ServiceGroup {
            group_id: "g".to_owned(),
            name: "Group".to_owned(),
            visibility: nexcab_core::Visibility::Shared,
            enabled: true,
            health_check: None,
            entries: vec![
                entry(
                    "live",
                    addr.port(),
                    Some(HealthCheck::Http {
                        path: "/health".to_owned(),
                    }),
                ),
                entry(
                    "dead",
                    dead_port,
                    Some(HealthCheck::Http {
                        path: "/health".to_owned(),
                    }),
                ),
                entry("noprobe", addr.port(), None),
            ],
        }],
    )
    .expect("snapshot");

    let timeout = Duration::from_millis(150);
    probe_snapshot(&health, &snapshot, timeout).await;
    assert_eq!(health.local_service_status("live"), ServiceStatus::Healthy);
    assert_eq!(
        health.local_service_status("noprobe"),
        ServiceStatus::Unknown,
        "entries without a probe stay unknown"
    );
    // Two failures stay unknown; the third marks unhealthy.
    probe_snapshot(&health, &snapshot, timeout).await;
    assert_eq!(health.local_service_status("dead"), ServiceStatus::Unknown);
    probe_snapshot(&health, &snapshot, timeout).await;
    assert_eq!(
        health.local_service_status("dead"),
        ServiceStatus::Unhealthy
    );
    // A single successful round recovers.
    health.record_probe("dead", true, 5_000);
    assert_eq!(health.local_service_status("dead"), ServiceStatus::Healthy);

    // Owner report carries every published entry, unknown included.
    let report = health.build_report(
        LOCAL,
        3,
        GRANT_1,
        7,
        &["live".to_owned(), "dead".to_owned(), "noprobe".to_owned()],
    );
    assert_eq!(report.report_seq, Some(7));
    assert_eq!(report.grant_id.as_deref(), Some(GRANT_1));
    assert_eq!(report.services.len(), 3);
    assert_eq!(report.services[0].status, ServiceStatus::Healthy);
    assert_eq!(report.services[2].status, ServiceStatus::Unknown);
    server.abort();
}

#[test]
fn wall_clock_jumps_do_not_change_monotonic_ttl_expiry() {
    use nexcab_daemon::health::HEALTH_REPORT_TTL_MS;
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("health.sqlite");
    let (_directory, health) = setup(&path, 1, 1);

    // Receive at monotonic 1000 ms with a far-future wall clock value.
    let wall_base = 1_700_000_000_000i64;
    health
        .apply_report_at(
            PEER,
            1,
            Some(GRANT_1),
            &report(1, 1, GRANT_1, &[("api", ServiceStatus::Healthy)]),
            1_000,
            wall_base,
        )
        .expect("report");

    // Wall clock jumped backward by one day at read time: TTL is evaluated on
    // the monotonic clock only, so the view is still healthy at +10 s.
    let fresh = health.view_at(PEER, "api", 1_000 + 10_000).expect("view");
    assert_eq!(fresh.status, ServiceStatus::Healthy);
    assert_eq!(
        fresh.observed_at_ms, wall_base,
        "display time keeps the wall receive timestamp"
    );

    // Wall clock jumped forward by one day: an unexpired report must not
    // expire early either.
    let not_expired = health
        .view_at(PEER, "api", 1_000 + HEALTH_REPORT_TTL_MS)
        .expect("view");
    assert_eq!(not_expired.status, ServiceStatus::Healthy);

    // Exactly one monotonic millisecond past the TTL the view expires even
    // when the wall clock is set far behind the receive time.
    let expired = health
        .view_at(PEER, "api", 1_000 + HEALTH_REPORT_TTL_MS + 1)
        .expect("view");
    assert_eq!(expired.status, ServiceStatus::Unknown);
    assert_eq!(expired.last_status, ServiceStatus::Healthy);
    assert_eq!(expired.observed_at_ms, wall_base);

    // A later report received with a wall clock one day behind resets the TTL
    // anchor on the monotonic clock, never reactivating the older value.
    health
        .apply_report_at(
            PEER,
            1,
            Some(GRANT_1),
            &report(1, 2, GRANT_1, &[("api", ServiceStatus::Unhealthy)]),
            1_000 + HEALTH_REPORT_TTL_MS + 5,
            wall_base - 86_400_000,
        )
        .expect("second report");
    let refreshed = health
        .view_at(PEER, "api", 1_000 + HEALTH_REPORT_TTL_MS + 6)
        .expect("view");
    assert_eq!(refreshed.status, ServiceStatus::Unhealthy);
    assert_eq!(refreshed.observed_at_ms, wall_base - 86_400_000);
    let still_expired = health
        .view_at(PEER, "api", 1_000 + 2 * HEALTH_REPORT_TTL_MS + 10)
        .expect("view");
    assert_eq!(
        still_expired.status,
        ServiceStatus::Unknown,
        "backward wall clock must not extend the new report TTL"
    );
}

#[test]
fn directory_version_change_and_revocation_hide_stale_views() {
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("health.sqlite");
    let (directory, health) = setup(&path, 3, 2);
    health
        .apply_report(
            PEER,
            3,
            Some(GRANT_1),
            &report(2, 1, GRANT_1, &[("api", ServiceStatus::Healthy)]),
            1_000,
        )
        .expect("v2 api report");
    assert_eq!(
        health.view(PEER, "api", 1_000).expect("view").status,
        ServiceStatus::Healthy
    );

    // Directory v3 removes `api` and keeps only `db`; the v2 view must not
    // survive the version change.
    let applied = directory
        .apply_snapshot(PEER, 3, GRANT_1, &directory_update(3, GRANT_1, &["db"]))
        .expect("apply v3");
    assert!(
        matches!(applied, ApplyOutcome::Applied { .. }),
        "{applied:?}"
    );
    assert!(
        health.view(PEER, "api", 2_000).is_none(),
        "removed entry must not be readable from the v2 projection"
    );
    let v3 = health
        .apply_report(
            PEER,
            3,
            Some(GRANT_1),
            &report(3, 1, GRANT_1, &[("db", ServiceStatus::Healthy)]),
            2_000,
        )
        .expect("v3 report");
    assert_eq!(
        v3,
        ReportOutcome::Applied {
            updated: 1,
            ignored_unknown: 0
        }
    );
    let views = health.views(PEER, 2_000);
    assert_eq!(views.len(), 1, "{views:?}");
    assert_eq!(views[0].entry_id, "db");
    assert_eq!(views[0].directory_version, 3);

    // Revoking the outbound edge hides health on read even before any explicit
    // coordinator notification and keeps the reverse edge/session irrelevant.
    set_relation(&path, PEER, "outbound", "revoked", GRANT_1);
    assert!(health.views(PEER, 2_000).is_empty());
    assert!(health.view(PEER, "db", 2_000).is_none());
    health.revoke_outbound(PEER);
    assert!(health.views(PEER, 2_000).is_empty());

    // Re-authorization with a new grant starts clean: an old-grant view cannot
    // mix into the new authorization.
    set_relation(&path, PEER, "outbound", "active", GRANT_2);
    assert!(
        health.views(PEER, 2_000).is_empty(),
        "old-grant views must not reappear after re-authorization"
    );
    let regrant = health
        .apply_report(
            PEER,
            3,
            Some(GRANT_2),
            &report(3, 1, GRANT_2, &[("db", ServiceStatus::Healthy)]),
            3_000,
        )
        .expect("regrant report");
    assert_eq!(
        regrant,
        ReportOutcome::Applied {
            updated: 1,
            ignored_unknown: 0
        }
    );
    assert_eq!(health.views(PEER, 3_000).len(), 1);
}

#[tokio::test]
async fn probe_round_stop_cancels_queued_and_inflight_tasks() {
    use nexcab_core::{HealthCheck, ServiceEntry, ServiceGroup, Upstream};
    use nexcab_daemon::health::{HEALTH_PROBE_CONCURRENCY, probe_snapshot_with_shutdown};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    use tokio::net::TcpListener;

    // One hanging HTTP endpoint: accepts connections and never answers.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let hang_port = listener.local_addr().expect("addr").port();
    let accepted = std::sync::Arc::new(AtomicUsize::new(0));
    let accepted_counter = std::sync::Arc::clone(&accepted);
    let hang_server = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            accepted_counter.fetch_add(1, Ordering::SeqCst);
            held.push(stream);
        }
    });

    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("health.sqlite");
    ensure_database(&path, LOCAL);
    let health = std::sync::Arc::new(HealthCoordinator::open(&path, LOCAL).expect("open"));

    // More hanging targets than the concurrency limit: the excess tasks queue
    // on the semaphore and must never start after shutdown flips.
    let entries: Vec<ServiceEntry> = (0..HEALTH_PROBE_CONCURRENCY * 2)
        .map(|index| {
            let entry_id = format!("hang{index}");
            ServiceEntry {
                ws: None,
                entry_id: entry_id.clone(),
                name: entry_id.clone(),
                endpoint_type: nexcab_core::EndpointType::HttpPath,
                endpoint: Some(format!("/{entry_id}/")),
                upstream: Upstream::parse(
                    &format!("http://127.0.0.1:{hang_port}/{entry_id}/"),
                    nexcab_core::EndpointType::HttpPath,
                    &entry_id,
                )
                .expect("upstream"),
                visibility: None,
                auth: false,
                health_check: Some(HealthCheck::Http {
                    path: "/health".to_owned(),
                }),
            }
        })
        .collect();
    let snapshot = std::sync::Arc::new(
        nexcab_core::RouteSnapshot::build(
            1,
            vec![ServiceGroup {
                group_id: "hangs".to_owned(),
                name: "Hangs".to_owned(),
                visibility: nexcab_core::Visibility::Shared,
                enabled: true,
                health_check: None,
                entries,
            }],
        )
        .expect("snapshot"),
    );

    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    let probe_health = std::sync::Arc::clone(&health);
    let probe_snapshot = std::sync::Arc::clone(&snapshot);
    let probe_trust = std::sync::Arc::new(nexcab_gateway::TrustLoader::new());
    let round = tokio::spawn(async move {
        // A 5 s per-probe timeout with 16 hanging targets would otherwise take
        // at least two timeout waves (~10 s) to finish.
        probe_snapshot_with_shutdown(
            &probe_health,
            &probe_snapshot,
            Duration::from_secs(5),
            shutdown_rx,
            probe_trust,
        )
        .await;
    });

    tokio::time::sleep(Duration::from_millis(150)).await;
    let started = accepted.load(Ordering::SeqCst);
    assert!(
        started > 0 && started <= HEALTH_PROBE_CONCURRENCY,
        "at most one in-flight wave may connect: {started}"
    );

    let stop_started = Instant::now();
    shutdown_tx.send(true).expect("signal shutdown");
    tokio::time::timeout(Duration::from_millis(300), round)
        .await
        .expect("probe round must stop within the stop budget")
        .expect("probe round join");
    let stop_elapsed = stop_started.elapsed();
    assert!(
        stop_elapsed < Duration::from_millis(300),
        "probe round stop took {stop_elapsed:?}"
    );

    // Cancelled probes record no result; queued probes never started.
    for index in 0..HEALTH_PROBE_CONCURRENCY * 2 {
        assert_eq!(
            health.local_service_status(&format!("hang{index}")),
            ServiceStatus::Unknown,
            "cancelled probe must not record a status"
        );
    }
    assert_eq!(
        accepted.load(Ordering::SeqCst),
        started,
        "no queued probe may start after shutdown"
    );
    hang_server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn health_probe_service_stop_and_join_is_bounded() {
    use nexcab_daemon::health::{HEALTH_PROBE_STOP_BUDGET, HealthProbeService};
    use nexcab_daemon::services::ServiceRegistry;
    use std::time::{Duration, Instant};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let hang_port = listener.local_addr().expect("addr").port();
    let hang_server = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            held.push(stream);
        }
    });

    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("health.sqlite");
    ensure_database(&path, LOCAL);
    let health = std::sync::Arc::new(HealthCoordinator::open(&path, LOCAL).expect("open"));

    let services_dir = temp.path().join("services");
    std::fs::create_dir_all(&services_dir).expect("services dir");
    let (registry, _consumer) =
        ServiceRegistry::open(&services_dir, 4).expect("open service registry");
    let mut toml = String::from(
        "name = \"Hangs\"\nvisibility = \"shared\"\nenabled = true\n\n[health_check]\ntype = \"http\"\npath = \"/health\"\n",
    );
    for index in 0..16 {
        toml.push_str(&format!(
            "\n[[entries]]\nid = \"hang{index}\"\nname = \"hang{index}\"\nendpoint_type = \"http_path\"\nendpoint = \"/hang{index}/\"\nupstream = \"http://127.0.0.1:{hang_port}/hang{index}/\"\n"
        ));
    }
    registry.add_group("hangs", &toml).expect("add group");
    let registry = std::sync::Arc::new(registry);

    let mut probe = HealthProbeService::spawn(
        std::sync::Arc::clone(&health),
        registry,
        Duration::from_secs(30),
        Duration::from_secs(5),
    )
    .expect("spawn probe service");
    // Let the first round reach the hanging targets.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let stop_started = Instant::now();
    let result = probe.stop_and_join();
    let elapsed = stop_started.elapsed();
    assert!(result.is_ok(), "probe thread must join: {result:?}");
    assert!(
        elapsed <= HEALTH_PROBE_STOP_BUDGET + Duration::from_millis(100),
        "probe stop_and_join took {elapsed:?} (budget {HEALTH_PROBE_STOP_BUDGET:?})"
    );
    for index in 0..16 {
        assert_eq!(
            health.local_service_status(&format!("hang{index}")),
            ServiceStatus::Unknown
        );
    }
    hang_server.abort();
}

#[test]
fn regrant_hides_old_health_before_first_new_report_and_rebinds_same_version() {
    // Path A: no explicit health cleanup or read between revoke and regrant;
    // the cached G1 view must not leak while G2 is active before any G2 report.
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("health.sqlite");
    let (directory, health) = setup(&path, 3, 2);
    health
        .apply_report(
            PEER,
            3,
            Some(GRANT_1),
            &report(2, 1, GRANT_1, &[("api", ServiceStatus::Healthy)]),
            1_000,
        )
        .expect("G1 report");
    assert_eq!(
        health.view(PEER, "api", 1_000).expect("view").status,
        ServiceStatus::Healthy
    );

    // Revoke G1 directly in the database without calling revoke_outbound.
    set_relation(&path, PEER, "outbound", "revoked", GRANT_1);
    // Activate G2 on the same edge, then accept an equal-version directory
    // snapshot through the directory coordinator for the new grant.
    set_relation(&path, PEER, "outbound", "active", GRANT_2);
    directory.on_session_ready(PEER, 3);
    let applied = directory
        .apply_snapshot(
            PEER,
            3,
            GRANT_2,
            &directory_update(2, GRANT_2, &["api", "db"]),
        )
        .expect("same-version G2 snapshot");
    assert!(
        matches!(applied, ApplyOutcome::Rebuilt { .. }),
        "{applied:?}"
    );
    // No explicit health cache cleanup or session reset happens here: the
    // read path alone must hide the cached G1 view.

    // Before the first G2 health report both single and list reads must hide
    // the cached G1 health without any explicit health cleanup call.
    assert!(
        health.view(PEER, "api", 2_000).is_none(),
        "single read exposed previous grant health"
    );
    assert!(
        health.views(PEER, 2_000).is_empty(),
        "list read exposed previous grant health"
    );

    // The first G2 report binds on the same directory version with a fresh
    // sequence space (seq 1 was already used by G1).
    let rebound = health
        .apply_report(
            PEER,
            3,
            Some(GRANT_2),
            &report(2, 1, GRANT_2, &[("api", ServiceStatus::Unhealthy)]),
            2_000,
        )
        .expect("G2 first report");
    assert_eq!(
        rebound,
        ReportOutcome::Applied {
            updated: 1,
            ignored_unknown: 0
        }
    );
    let view = health.view(PEER, "api", 2_000).expect("G2 view");
    assert_eq!(view.status, ServiceStatus::Unhealthy);
    assert_eq!(view.directory_version, 2);
    assert_eq!(view.report_seq, 1);
    assert_eq!(health.views(PEER, 2_000).len(), 1);

    // A late G1 report arriving after G2 is active is rejected and never
    // changes or restores the G1 view.
    let late_g1 = health.apply_report(
        PEER,
        3,
        Some(GRANT_1),
        &report(2, 2, GRANT_1, &[("api", ServiceStatus::Healthy)]),
        3_000,
    );
    assert!(
        matches!(late_g1, Err(HealthError::GrantMismatch { .. })),
        "late old-grant report must be rejected: {late_g1:?}"
    );
    assert_eq!(
        health.view(PEER, "api", 3_000).expect("view").status,
        ServiceStatus::Unhealthy
    );
    assert_eq!(health.views(PEER, 3_000).len(), 1);
}

#[test]
fn regrant_after_read_does_not_resurrect_old_grant_view() {
    // Path B: reading while revoked clears the cache; re-authorization and a
    // same-version snapshot must still hide old health until a new report.
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("health.sqlite");
    let (directory, health) = setup(&path, 4, 2);
    health
        .apply_report(
            PEER,
            4,
            Some(GRANT_1),
            &report(2, 1, GRANT_1, &[("api", ServiceStatus::Healthy)]),
            1_000,
        )
        .expect("G1 report");

    set_relation(&path, PEER, "outbound", "revoked", GRANT_1);
    assert!(health.views(PEER, 1_500).is_empty());
    assert!(health.view(PEER, "api", 1_500).is_none());

    set_relation(&path, PEER, "outbound", "active", GRANT_2);
    let applied = directory
        .apply_snapshot(
            PEER,
            4,
            GRANT_2,
            &directory_update(2, GRANT_2, &["api", "db"]),
        )
        .expect("same-version G2 snapshot");
    assert!(
        matches!(applied, ApplyOutcome::Rebuilt { .. }),
        "{applied:?}"
    );
    assert!(
        health.views(PEER, 1_600).is_empty(),
        "old grant view resurrected after re-authorization"
    );
    assert!(health.view(PEER, "api", 1_600).is_none());

    // Old-grant report is rejected both before and after a G2 report.
    let early_late_g1 = health.apply_report(
        PEER,
        4,
        Some(GRANT_1),
        &report(2, 2, GRANT_1, &[("api", ServiceStatus::Healthy)]),
        1_700,
    );
    assert!(
        matches!(early_late_g1, Err(HealthError::GrantMismatch { .. })),
        "{early_late_g1:?}"
    );
    assert!(health.views(PEER, 1_700).is_empty());

    health
        .apply_report(
            PEER,
            4,
            Some(GRANT_2),
            &report(2, 1, GRANT_2, &[("api", ServiceStatus::Healthy)]),
            1_800,
        )
        .expect("G2 report");
    assert_eq!(health.views(PEER, 1_800).len(), 1);
}

#[test]
fn projection_read_error_hides_reads_and_preserves_replay_watermark() {
    use nexcab_daemon::health::HEALTH_REPORT_TTL_MS;
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("health.sqlite");
    let (_directory, health) = setup(&path, 3, 2);
    let seq7 = report(2, 7, GRANT_1, &[("api", ServiceStatus::Healthy)]);
    health
        .apply_report(PEER, 3, Some(GRANT_1), &seq7, 1_000)
        .expect("seq7 accepted");
    let before = health.view(PEER, "api", 1_000).expect("view");
    assert_eq!(before.report_seq, 7);
    assert_eq!(before.observed_at_ms, 1_000);

    // Inject a projection decode error: snapshot becomes undecodable bytes.
    let db = Connection::open(&path).expect("db");
    let snapshot: Vec<u8> = db
        .query_row(
            "SELECT snapshot FROM remote_directory_projections WHERE source_node_id=?1",
            [PEER],
            |row| row.get(0),
        )
        .expect("snapshot");
    db.execute(
        "UPDATE remote_directory_projections SET snapshot=x'00' WHERE source_node_id=?1",
        [PEER],
    )
    .expect("corrupt snapshot");

    // Single and list reads hide while the projection cannot be read.
    assert!(health.view(PEER, "api", 2_000).is_none());
    assert!(health.views(PEER, 2_000).is_empty());
    assert!(health.view_now(PEER, "api").is_none());
    assert!(health.views_now(PEER).is_empty());

    // Restore the exact snapshot: same grant, generation and version.
    db.execute(
        "UPDATE remote_directory_projections SET snapshot=?1 WHERE source_node_id=?2",
        params![snapshot, PEER],
    )
    .expect("restore snapshot");

    // Same sequence must be a replay, not a fresh accept, and must not refresh
    // the receive time or the TTL anchor.
    let same = health
        .apply_report(PEER, 3, Some(GRANT_1), &seq7, 3_000)
        .expect("same seq evaluated");
    assert_eq!(
        same,
        ReportOutcome::Replay {
            last_seq: 7,
            reported: 7
        },
        "read error must not reset the sequence watermark"
    );
    let low = health
        .apply_report(
            PEER,
            3,
            Some(GRANT_1),
            &report(2, 6, GRANT_1, &[("api", ServiceStatus::Unhealthy)]),
            3_000,
        )
        .expect("low seq evaluated");
    assert_eq!(
        low,
        ReportOutcome::Replay {
            last_seq: 7,
            reported: 6
        }
    );
    let unchanged = health.view(PEER, "api", 3_000).expect("view");
    assert_eq!(unchanged.observed_at_ms, 1_000, "TTL must not refresh");
    assert_eq!(unchanged.status, ServiceStatus::Healthy);
    let expired = health
        .view(PEER, "api", 1_000 + HEALTH_REPORT_TTL_MS + 1)
        .expect("view");
    assert_eq!(
        expired.status,
        ServiceStatus::Unknown,
        "TTL still measured from the original accepted report"
    );

    // A strictly higher sequence is accepted and refreshes the receive time.
    let next = health
        .apply_report(
            PEER,
            3,
            Some(GRANT_1),
            &report(2, 8, GRANT_1, &[("api", ServiceStatus::Unhealthy)]),
            4_000,
        )
        .expect("new seq accepted");
    assert_eq!(
        next,
        ReportOutcome::Applied {
            updated: 1,
            ignored_unknown: 0
        }
    );
    let refreshed = health.view(PEER, "api", 4_000).expect("view");
    assert_eq!(refreshed.report_seq, 8);
    assert_eq!(refreshed.observed_at_ms, 4_000);
    assert_eq!(refreshed.status, ServiceStatus::Unhealthy);
}

#[test]
fn authorization_read_error_hides_reads_and_preserves_replay_watermark() {
    use nexcab_daemon::health::HEALTH_REPORT_TTL_MS;
    let temp = tempfile::tempdir().expect("temp");
    let path = temp.path().join("health.sqlite");
    let (_directory, health) = setup(&path, 5, 2);
    let seq7 = report(2, 7, GRANT_1, &[("api", ServiceStatus::Healthy)]);
    health
        .apply_report(PEER, 5, Some(GRANT_1), &seq7, 1_000)
        .expect("seq7 accepted");

    // Inject an authorization query failure by renaming the relations table.
    let db = Connection::open(&path).expect("db");
    db.execute("ALTER TABLE relations RENAME TO relations_offline", [])
        .expect("rename relations");

    assert!(health.view(PEER, "api", 2_000).is_none());
    assert!(health.views(PEER, 2_000).is_empty());
    assert!(health.view_now(PEER, "api").is_none());
    assert!(health.views_now(PEER).is_empty());

    // Restore the table: grant, generation and version are unchanged.
    db.execute("ALTER TABLE relations_offline RENAME TO relations", [])
        .expect("restore relations");

    let same = health
        .apply_report(PEER, 5, Some(GRANT_1), &seq7, 3_000)
        .expect("same seq evaluated");
    assert_eq!(
        same,
        ReportOutcome::Replay {
            last_seq: 7,
            reported: 7
        },
        "authorization read error must not reset the sequence watermark"
    );
    let low = health
        .apply_report(
            PEER,
            5,
            Some(GRANT_1),
            &report(2, 5, GRANT_1, &[("api", ServiceStatus::Unhealthy)]),
            3_000,
        )
        .expect("low seq evaluated");
    assert_eq!(
        low,
        ReportOutcome::Replay {
            last_seq: 7,
            reported: 5
        }
    );
    let unchanged = health.view(PEER, "api", 3_000).expect("view");
    assert_eq!(unchanged.observed_at_ms, 1_000, "TTL must not refresh");
    let expired = health
        .view(PEER, "api", 1_000 + HEALTH_REPORT_TTL_MS + 1)
        .expect("view");
    assert_eq!(expired.status, ServiceStatus::Unknown);

    let next = health
        .apply_report(
            PEER,
            5,
            Some(GRANT_1),
            &report(2, 8, GRANT_1, &[("api", ServiceStatus::Healthy)]),
            4_000,
        )
        .expect("new seq accepted");
    assert_eq!(
        next,
        ReportOutcome::Applied {
            updated: 1,
            ignored_unknown: 0
        }
    );
    let refreshed = health.view(PEER, "api", 4_000).expect("view");
    assert_eq!(refreshed.report_seq, 8);
    assert_eq!(refreshed.observed_at_ms, 4_000);
}
