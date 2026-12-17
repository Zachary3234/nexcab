use std::sync::Arc;
use std::time::Duration;

use super::*;

fn tight_limits(queue_timeout: Duration) -> InvocationLimits {
    InvocationLimits {
        per_service_in_flight: 1,
        global_in_flight: 1,
        per_service_queue: 1,
        global_queue: 1,
        queue_timeout,
        ..InvocationLimits::default()
    }
    .normalized()
}

#[tokio::test]
async fn cancelled_queue_wait_releases_global_and_per_service_counters() {
    let budget = Arc::new(InvocationBudget::new(tight_limits(Duration::from_millis(
        500,
    ))));
    let first = budget
        .acquire("svc-a", Duration::from_millis(50))
        .await
        .expect("first permit");
    assert_eq!(budget.snapshot(), (1, 0, 1));

    let waiter_budget = Arc::clone(&budget);
    let waiter = tokio::spawn(async move {
        waiter_budget
            .acquire("svc-a", Duration::from_millis(500))
            .await
    });
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert_eq!(budget.snapshot(), (1, 1, 1), "waiter queued before cancel");
    assert_eq!(budget.queued_for("svc-a"), 1);

    waiter.abort();
    let _ = waiter.await;
    assert_eq!(
        budget.snapshot(),
        (1, 0, 1),
        "cancelling the waiter must clear total_queued"
    );
    assert_eq!(
        budget.queued_for("svc-a"),
        0,
        "cancelling the waiter must clear per-service queued"
    );

    drop(first);
    assert_eq!(budget.snapshot(), (0, 0, 0));

    // Queue capacity is usable again: a new waiter queues instead of
    // hitting a stale overloaded decision, and acquires once released.
    let holder = budget
        .acquire("svc-a", Duration::from_millis(10))
        .await
        .expect("permit reacquired");
    let waiter_budget = Arc::clone(&budget);
    let waiter = tokio::spawn(async move {
        waiter_budget
            .acquire("svc-a", Duration::from_millis(200))
            .await
    });
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert_eq!(budget.snapshot(), (1, 1, 1));
    drop(holder);
    let acquired = waiter.await.expect("waiter join").expect("permit granted");
    assert_eq!(budget.snapshot().0, 1);
    assert_eq!(budget.snapshot().1, 0);
    drop(acquired);
    assert_eq!(budget.snapshot(), (0, 0, 0));
    assert_eq!(budget.queued_for("svc-a"), 0);
}

#[tokio::test]
async fn queue_deadline_and_release_race_stays_consistent() {
    for iteration in 0..40u64 {
        let budget = Arc::new(InvocationBudget::new(tight_limits(Duration::from_millis(
            8,
        ))));
        let first = budget
            .acquire("svc-a", Duration::from_millis(50))
            .await
            .expect("first permit");
        let waiter_budget = Arc::clone(&budget);
        let waiter = tokio::spawn(async move {
            waiter_budget
                .acquire("svc-a", Duration::from_millis(8))
                .await
        });
        tokio::time::sleep(Duration::from_micros(iteration * 250)).await;
        drop(first);
        let acquired = waiter.await.expect("waiter join");
        assert_eq!(
            budget.snapshot().1,
            0,
            "iteration {iteration}: queued cleaned"
        );
        assert_eq!(budget.queued_for("svc-a"), 0);
        match acquired {
            Some(permit) => {
                assert_eq!(budget.snapshot().0, 1, "iteration {iteration}");
                drop(permit);
            }
            None => assert_eq!(budget.snapshot().0, 0, "iteration {iteration}"),
        }
        assert_eq!(budget.snapshot(), (0, 0, 0), "iteration {iteration}");
    }
}

#[tokio::test]
async fn expired_queued_waiter_never_receives_late_permit() {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    let budget = Arc::new(InvocationBudget::new(tight_limits(Duration::from_millis(
        30,
    ))));
    let first = budget
        .acquire("svc-a", Duration::from_millis(50))
        .await
        .expect("first permit");
    let mut waiter = Box::pin(budget.acquire("svc-a", Duration::from_millis(30)));
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    // First poll without releasing the holder: the waiter queues and pends.
    assert!(matches!(waiter.as_mut().poll(&mut context), Poll::Pending));
    assert_eq!(
        budget.snapshot(),
        (1, 1, 1),
        "waiter queued: (in_flight, queued)"
    );
    assert_eq!(budget.queued_for("svc-a"), 1);

    // Release the holder only after the queue deadline passed while the
    // waiter was not polled (scheduling delay): resuming the waiter must
    // reject instead of granting a late permit.
    drop(first);
    std::thread::sleep(Duration::from_millis(60));
    let resumed = waiter.as_mut().poll(&mut context);
    assert!(
        matches!(resumed, Poll::Ready(None)),
        "expired queued waiter must return None, not a late permit"
    );
    assert_eq!(budget.snapshot(), (0, 0, 0));
    assert_eq!(budget.queued_for("svc-a"), 0);

    // The budget and queue capacity stay usable for a fresh caller.
    let fresh = budget
        .acquire("svc-a", Duration::from_millis(50))
        .await
        .expect("fresh permit after expired waiter");
    assert_eq!(budget.snapshot(), (1, 0, 1));
    drop(fresh);
    assert_eq!(budget.snapshot(), (0, 0, 0));
}

#[tokio::test]
async fn queued_waiter_granted_before_deadline_keeps_counts_balanced() {
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    let budget = Arc::new(InvocationBudget::new(tight_limits(Duration::from_millis(
        80,
    ))));
    let first = budget
        .acquire("svc-a", Duration::from_millis(50))
        .await
        .expect("first permit");
    let mut waiter = Box::pin(budget.acquire("svc-a", Duration::from_millis(80)));
    let waker = Waker::noop();
    let mut context = Context::from_waker(waker);
    assert!(matches!(waiter.as_mut().poll(&mut context), Poll::Pending));
    assert_eq!(budget.snapshot(), (1, 1, 1));

    // Release before the deadline and resume: the waiter is granted.
    drop(first);
    match waiter.as_mut().poll(&mut context) {
        Poll::Ready(Some(permit)) => {
            assert_eq!(budget.snapshot(), (1, 0, 1));
            assert_eq!(budget.queued_for("svc-a"), 0);
            drop(permit);
        }
        other => panic!(
            "expected permit before deadline, got {:?}",
            other.is_ready()
        ),
    }
    assert_eq!(budget.snapshot(), (0, 0, 0));
    assert_eq!(budget.queued_for("svc-a"), 0);
}

#[tokio::test]
async fn queue_full_rejects_without_leaking_counters() {
    let budget = Arc::new(InvocationBudget::new(tight_limits(Duration::from_millis(
        500,
    ))));
    let first = budget
        .acquire("svc-a", Duration::from_millis(50))
        .await
        .expect("first permit");
    let waiter_budget = Arc::clone(&budget);
    let waiter = tokio::spawn(async move {
        waiter_budget
            .acquire("svc-a", Duration::from_millis(500))
            .await
    });
    tokio::time::sleep(Duration::from_millis(15)).await;
    assert_eq!(budget.snapshot(), (1, 1, 1));
    // Queue is full: an additional acquire fails immediately and does not
    // alter the counters.
    assert!(
        budget
            .acquire("svc-a", Duration::from_millis(500))
            .await
            .is_none()
    );
    assert_eq!(budget.snapshot(), (1, 1, 1));
    assert_eq!(budget.queued_for("svc-a"), 1);
    waiter.abort();
    let _ = waiter.await;
    drop(first);
    assert_eq!(budget.snapshot(), (0, 0, 0));
    assert_eq!(budget.queued_for("svc-a"), 0);
}
