//! Unified daemon shutdown, resource release and budget diagnostics.

use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexcab_gateway::{
    FAILURE_CLEANUP, FAILURE_DRAIN_TIMEOUT, FAILURE_HEALTH_PROBE, FAILURE_LOG_FLUSH,
    FAILURE_STORAGE_CLOSE, FAILURE_TASK_COLLECT_TIMEOUT, FAILURE_TASKS_ABORTED,
    FAILURE_TASKS_REMAIN, FAILURE_THREAD_TARGET, FAILURE_THREADS_UNJOINED, FAILURE_TOTAL_BUDGET,
    GatewayServeOutcome, StopCause, StopCoordinator, TOTAL_SHUTDOWN_BUDGET,
    assess_completion_times, deadline_exceeded, elapsed_since, task_collection_deadline_for,
    thread_target_for, total_deadline_for,
};

use crate::admin::AdminServer;
use crate::gateway::GatewayService;
use crate::runtime::DaemonRuntime;

use super::signals::shutdown_event_stats;
use super::{EXIT_FAILURE, EXIT_OK};
#[cfg(test)]
use crate::app::test_hooks;

/// Tail reserved from the shared T0+200 ms deadline for admin endpoint
/// release, storage/log close and summary emission after component joins.
const SHUTDOWN_CLEANUP_RESERVE: Duration = Duration::from_millis(50);
/// Tail reserved from the shared T0+200 ms deadline for final stderr summary
/// emission and process exit after the storage/log close worker is detached.
const SHUTDOWN_EXIT_RESERVE: Duration = Duration::from_millis(20);

/// Unified resource release path for startup failures and normal/failure stops.
/// Resources are options so uncreated pieces are skipped, the gateway thread is
/// joined exactly once before releasing the admin endpoint and storage/log,
/// and all failure causes/bits are preserved in diagnostics and exit status.
pub(super) fn finalize_daemon(
    coordinator: Arc<StopCoordinator>,
    mut runtime: Option<DaemonRuntime>,
    mut server: Option<AdminServer>,
    mut gateway: Option<GatewayService>,
    startup_failure: Option<String>,
) -> ExitCode {
    if startup_failure.is_some() {
        coordinator.request_stop(StopCause::StartupFailure);
    }
    if !coordinator.is_stopped() {
        coordinator.request_stop(StopCause::GatewayFailed);
    }
    let t0 = coordinator
        .origin()
        .unwrap_or_else(|| coordinator.request_stop(StopCause::GatewayFailed));
    // Broadcast component stop signals at T0 so the node listener/peer workers
    // and health probe loop stop concurrently with gateway draining instead of
    // serially after the gateway join.
    if let Some(runtime) = runtime.as_mut() {
        runtime.request_component_stop();
    }
    let mut failure_messages: Vec<String> = Vec::new();
    if let Some(message) = startup_failure.as_ref() {
        failure_messages.push(format!("startup failure: {message}"));
    }

    let mut gateway_outcome: Option<GatewayServeOutcome> = None;
    let mut runtime_dropped_at: Option<Duration> = None;
    let mut joined_gateway = false;
    let mut join_returned_at = Instant::now();
    if let Some(mut gateway_service) = gateway.take() {
        joined_gateway = true;
        let join_result = gateway_service.join_thread();
        #[cfg(test)]
        test_hooks::inject_delay("join_delay");
        join_returned_at = Instant::now();
        match join_result {
            Ok(result) => {
                gateway_outcome = result.outcome;
                runtime_dropped_at = result.runtime_dropped_at;
                if result.panicked {
                    coordinator.mark_failure_cause(StopCause::GatewayPanic);
                }
                if let Some(error) = result.startup_error {
                    if startup_failure.is_none() {
                        failure_messages.push(format!("gateway startup error: {error}"));
                    }
                    coordinator.request_stop(StopCause::StartupFailure);
                }
            }
            Err(error) => {
                coordinator.mark_failure_cause(StopCause::GatewayPanic);
                failure_messages.push(format!("gateway join failure: {error}"));
            }
        }
    }

    let active_tasks_after_join = coordinator.active_tasks();
    if active_tasks_after_join != 0 {
        coordinator.mark_failure(FAILURE_TASKS_REMAIN);
        failure_messages.push(format!(
            "gateway tasks still active after join: {active_tasks_after_join}"
        ));
    }
    if let Some(outcome) = gateway_outcome.as_ref() {
        if let Some(error) = outcome.listener_error.as_ref() {
            coordinator.mark_failure_cause(StopCause::GatewayListenerError);
            failure_messages.push(format!("gateway listener failure: {error}"));
        }
        if outcome.drain_timed_out {
            coordinator.mark_failure(FAILURE_DRAIN_TIMEOUT);
        }
        if outcome.aborted_connections > 0 {
            coordinator.mark_failure(FAILURE_TASKS_ABORTED);
        }
        if outcome.join_timed_out {
            coordinator.mark_failure(FAILURE_TASK_COLLECT_TIMEOUT);
        }
        if outcome.panicked {
            coordinator.mark_failure_cause(StopCause::GatewayPanic);
        }
        if outcome.active_tasks_after != 0 {
            coordinator.mark_failure(FAILURE_TASKS_REMAIN);
        }
    }
    let tasks_collected_instant = gateway_outcome
        .as_ref()
        .and_then(|outcome| outcome.tasks_collected_at)
        .map(|relative| t0 + relative);
    #[cfg(test)]
    let tasks_collected_instant = if test_hooks::fault_enabled("task_collection_timeout")
        && tasks_collected_instant.is_some()
    {
        Some(task_collection_deadline_for(t0) + Duration::from_millis(10))
    } else {
        tasks_collected_instant
    };
    if let Some(collected_at) = tasks_collected_instant {
        if deadline_exceeded(collected_at, task_collection_deadline_for(t0)) {
            coordinator.mark_failure(FAILURE_TASK_COLLECT_TIMEOUT);
        }
    }
    if joined_gateway && deadline_exceeded(join_returned_at, thread_target_for(t0)) {
        coordinator.mark_failure(FAILURE_THREAD_TARGET);
    }

    let join_returned_elapsed = elapsed_since(t0, join_returned_at);
    let task_collect_deadline = task_collection_deadline_for(t0);
    let thread_target = thread_target_for(t0);
    let total_deadline = total_deadline_for(t0);
    // Components were signalled at T0; wait for them only within the shared
    // T0 deadline while reserving tail time for admin release and storage/log
    // close. A component that misses the deadline is detached and reported.
    let component_deadline = total_deadline
        .checked_sub(SHUTDOWN_CLEANUP_RESERVE)
        .filter(|deadline| *deadline > Instant::now())
        .unwrap_or_else(Instant::now);
    let stop_report = runtime
        .as_mut()
        .map(|runtime| runtime.stop_components_before(component_deadline))
        .unwrap_or_default();
    let mut unjoined_threads = stop_report.unjoined_threads.clone();
    let mut cleanup_error: Option<String> = None;
    if !stop_report.errors.is_empty() {
        coordinator.mark_failure(FAILURE_CLEANUP);
        if stop_report.health_probe_failed {
            coordinator.mark_failure(FAILURE_HEALTH_PROBE);
        }
        cleanup_error = Some(format!(
            "runtime shutdown failed: {}",
            stop_report.errors.join("; ")
        ));
    }
    if !unjoined_threads.is_empty() {
        coordinator.mark_failure(FAILURE_THREADS_UNJOINED);
    }
    let failure_summary = format_shutdown_summary(
        &coordinator,
        join_returned_elapsed,
        thread_target.saturating_duration_since(t0),
        task_collect_deadline.saturating_duration_since(t0),
        total_deadline.saturating_duration_since(t0),
        active_tasks_after_join,
        runtime_dropped_at,
        &unjoined_threads,
        cleanup_error.as_deref(),
        false,
    );

    let has_failure = coordinator.has_failure();
    if let Some(diagnostics) = runtime.as_mut() {
        if let Some(message) = startup_failure.as_ref() {
            if diagnostics
                .log_error_flush(&format!("startup failure: {message}"))
                .is_err()
            {
                coordinator.mark_failure(FAILURE_LOG_FLUSH);
            }
        }
        if has_failure {
            let outcome_fields = match gateway_outcome.as_ref() {
                Some(outcome) => format!(
                    "drained={} aborted={} drain_timed_out={} join_timed_out={} drain_elapsed={:?} tasks_collected_elapsed={:?} gateway_observed_at={:?} listener_closed_at={:?} tasks_collected_at={:?} panicked={}",
                    outcome.drained_connections,
                    outcome.aborted_connections,
                    outcome.drain_timed_out,
                    outcome.join_timed_out,
                    outcome.drain_elapsed,
                    outcome.tasks_collected_elapsed,
                    outcome.gateway_observed_at,
                    outcome.listener_closed_at,
                    outcome.tasks_collected_at,
                    outcome.panicked,
                ),
                None => "gateway_thread=not_started".to_owned(),
            };
            if diagnostics
                .log_error_flush(&format!(
                    "gateway shutdown budget: {outcome_fields} {failure_summary}"
                ))
                .is_err()
            {
                coordinator.mark_failure(FAILURE_LOG_FLUSH);
            }
        }
        let _ = diagnostics.log_info_flush(&format!(
            "gateway shutdown sequence: {failure_summary} listener_closed={:?} tasks_collected={:?} gateway_observed_at={:?}",
            gateway_outcome
                .as_ref()
                .and_then(|outcome| outcome.listener_closed_at),
            gateway_outcome
                .as_ref()
                .and_then(|outcome| outcome.tasks_collected_at),
            gateway_outcome
                .as_ref()
                .and_then(|outcome| outcome.gateway_observed_at),
        ));
    }

    // Release only this process's admin listener/endpoint, then storage and log.
    let had_admin_server = server.is_some();
    drop(server.take());
    let admin_released_at = Instant::now();
    if had_admin_server {
        if let Some(diagnostics) = runtime.as_mut() {
            let _ = diagnostics.log_info_flush(&format!(
                "shutdown: admin endpoint released admin_released_at_t0={:?}",
                elapsed_since(t0, admin_released_at)
            ));
        }
    }
    // Close storage/log on a dedicated worker so the blocking close can
    // overlap the tail of the shared budget. Normal closes finish in a few
    // milliseconds; when the worker misses the deadline it is detached and
    // reported as an unjoined `storage-close` thread (never claimed closed).
    let storage_deadline = total_deadline
        .checked_sub(SHUTDOWN_EXIT_RESERVE)
        .filter(|deadline| *deadline > Instant::now())
        .unwrap_or_else(Instant::now);
    let mut storage_close_error: Option<String> = None;
    let mut storage_unjoined = false;
    if let Some(mut runtime) = runtime.take() {
        let closables = runtime.take_closables();
        match std::thread::Builder::new()
            .name("nexcab-storage-close".to_owned())
            .spawn(move || closables.close_storage_and_log())
        {
            Ok(handle) => {
                while !handle.is_finished() {
                    if Instant::now() >= storage_deadline {
                        storage_unjoined = true;
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(1));
                }
                if storage_unjoined {
                    drop(handle);
                    storage_close_error = Some(
                        "storage/log close did not complete within budget; logger sync_all incomplete"
                            .to_owned(),
                    );
                } else {
                    match handle.join() {
                        Ok(Ok(())) => {}
                        Ok(Err(error)) => {
                            storage_close_error = Some(format!("runtime shutdown failed: {error}"));
                        }
                        Err(_) => {
                            storage_close_error = Some("storage close thread panicked".to_owned());
                        }
                    }
                }
            }
            Err(error) => {
                storage_close_error = Some(format!("storage close thread spawn failed: {error}"));
            }
        }
    }
    let log_sync_incomplete = storage_unjoined;
    if let Some(error) = storage_close_error.as_ref() {
        coordinator.mark_failure(FAILURE_CLEANUP);
        coordinator.mark_failure(FAILURE_STORAGE_CLOSE);
        if storage_unjoined && !unjoined_threads.contains(&"storage-close") {
            unjoined_threads.push("storage-close");
        }
        if !unjoined_threads.is_empty() {
            coordinator.mark_failure(FAILURE_THREADS_UNJOINED);
        }
        cleanup_error = Some(match cleanup_error {
            Some(previous) => format!("{previous}; {error}"),
            None => format!("runtime shutdown failed: {error}"),
        });
    }
    let shutdown_error = cleanup_error.clone();
    #[cfg(test)]
    test_hooks::inject_delay("release_delay");
    let released_at = Instant::now();
    let assessment =
        assess_completion_times(t0, tasks_collected_instant, join_returned_at, released_at);
    if joined_gateway {
        if assessment.task_collection {
            coordinator.mark_failure(FAILURE_TASK_COLLECT_TIMEOUT);
        }
        if assessment.thread_target {
            coordinator.mark_failure(FAILURE_THREAD_TARGET);
        }
    }
    let total_overrun = joined_gateway
        && (assessment.total_budget || deadline_exceeded(released_at, total_deadline));
    if total_overrun {
        coordinator.mark_failure(FAILURE_TOTAL_BUDGET);
    }
    let exit_ok = !coordinator.has_failure()
        && coordinator.first_cause() == Some(StopCause::Signal)
        && !total_overrun;
    let final_failure_summary = format_shutdown_summary(
        &coordinator,
        join_returned_elapsed,
        thread_target.saturating_duration_since(t0),
        task_collect_deadline.saturating_duration_since(t0),
        total_deadline.saturating_duration_since(t0),
        active_tasks_after_join,
        runtime_dropped_at,
        &unjoined_threads,
        cleanup_error.as_deref(),
        log_sync_incomplete,
    );
    for message in failure_messages {
        eprintln!("nexcabd: {message}");
    }
    if coordinator.has_failure() && startup_failure.is_none() {
        eprintln!(
            "nexcabd: gateway shutdown budget: {final_failure_summary} admin_released_at_t0={:?} released_at_t0={:?}",
            elapsed_since(t0, admin_released_at),
            elapsed_since(t0, released_at)
        );
    }
    if total_overrun {
        eprintln!(
            "nexcabd: shutdown exceeded total budget: t0_to_release={:?} limit={TOTAL_SHUTDOWN_BUDGET:?}",
            elapsed_since(t0, released_at)
        );
    }
    if let Some(error) = shutdown_error {
        eprintln!("nexcabd: {error}");
    }
    let stats = shutdown_event_stats();
    let stats_suffix = if stats.is_empty() {
        String::new()
    } else {
        format!(" {stats}")
    };
    eprintln!(
        "nexcabd: shutdown timing: gateway_observed_at_t0={:?} tasks_collected_at_t0={:?} join_returned_at_t0={:?} admin_released_at_t0={:?} released_at_t0={:?}{stats_suffix}",
        gateway_outcome
            .as_ref()
            .and_then(|outcome| outcome.gateway_observed_at),
        gateway_outcome
            .as_ref()
            .and_then(|outcome| outcome.tasks_collected_at),
        elapsed_since(t0, join_returned_at),
        elapsed_since(t0, admin_released_at),
        elapsed_since(t0, released_at),
    );
    if exit_ok {
        ExitCode::from(EXIT_OK)
    } else {
        ExitCode::from(EXIT_FAILURE)
    }
}

#[allow(clippy::too_many_arguments)]
fn format_shutdown_summary(
    coordinator: &StopCoordinator,
    join_returned_elapsed: Duration,
    thread_target: Duration,
    task_collect_deadline: Duration,
    total_deadline: Duration,
    active_tasks_after_join: usize,
    runtime_dropped_at: Option<Duration>,
    unjoined_threads: &[&'static str],
    cleanup_error: Option<&str>,
    log_sync_incomplete: bool,
) -> String {
    let unjoined_names = if unjoined_threads.is_empty() {
        "none".to_owned()
    } else {
        unjoined_threads.join(",")
    };
    format!(
        "first_cause={} failures={} t0_to_join_returned={:?} thread_target={:?} task_collect_deadline={:?} total_deadline={:?} task_count_after_join={} runtime_dropped_at_t0={:?} threads_unjoined={} unjoined_threads={} cleanup_error={} log_sync_incomplete={}",
        coordinator
            .first_cause()
            .map(StopCause::as_str)
            .unwrap_or("none"),
        coordinator.failure_names(),
        join_returned_elapsed,
        thread_target,
        task_collect_deadline,
        total_deadline,
        active_tasks_after_join,
        runtime_dropped_at,
        unjoined_threads.len(),
        unjoined_names,
        cleanup_error.unwrap_or("none"),
        log_sync_incomplete,
    )
}
