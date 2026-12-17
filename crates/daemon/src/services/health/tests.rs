use std::time::{Duration, Instant};

use super::*;

#[test]
fn probe_service_bounded_join_reports_unjoined_slow_thread() {
    let (shutdown, _rx) = tokio::sync::watch::channel(false);
    let join = std::thread::spawn(|| {
        std::thread::sleep(Duration::from_millis(350));
    });
    let mut service = HealthProbeService {
        shutdown,
        join: Some(join),
    };
    let started = Instant::now();
    let (result, unjoined) =
        service.stop_and_join_before(Instant::now() + Duration::from_millis(40));
    assert!(result.is_err(), "slow probe thread must not join in budget");
    assert!(unjoined, "slow probe thread must be reported unjoined");
    assert!(
        started.elapsed() < Duration::from_millis(200),
        "bounded join waited too long: {:?}",
        started.elapsed()
    );
}

#[test]
fn probe_service_bounded_join_reports_clean_fast_thread() {
    let (shutdown, _rx) = tokio::sync::watch::channel(false);
    let join = std::thread::spawn(|| {});
    let mut service = HealthProbeService {
        shutdown,
        join: Some(join),
    };
    let (result, unjoined) =
        service.stop_and_join_before(Instant::now() + Duration::from_millis(100));
    assert!(result.is_ok(), "fast thread must join: {result:?}");
    assert!(!unjoined);
}
