//! nexcabd daemon entry point.
//!
//! The only resident process: initializes the local runtime (home layout,
//! identity, storage, log), binds the per-user local administration endpoint,
//! and serves management protocol requests until shutdown. On Unix, SIGINT and
//! SIGTERM request a clean shutdown that interrupts both the accept wait and
//! connection reads/writes, removes the endpoint, and flushes storage and log.

use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexcab_daemon::admin::{AdminServer, ServeError};
use nexcab_daemon::gateway::{GATEWAY_STARTUP_TIMEOUT, GatewayService};
use nexcab_daemon::runtime::DaemonRuntime;
#[cfg(unix)]
use nexcab_daemon::shutdown_stream::ShutdownAwareStream;
use nexcab_gateway::{
    FAILURE_CLEANUP, FAILURE_DRAIN_TIMEOUT, FAILURE_LOG_FLUSH, FAILURE_TASK_COLLECT_TIMEOUT,
    FAILURE_TASKS_ABORTED, FAILURE_TASKS_REMAIN, FAILURE_THREAD_TARGET, FAILURE_TOTAL_BUDGET,
    GatewayServeOutcome, SignalCheck, StopCause, StopCoordinator, TOTAL_SHUTDOWN_BUDGET,
    deadline_exceeded, elapsed_since, task_collection_deadline_for, thread_target_for,
    total_deadline_for,
};
use nexcab_platform::{AdminEndpoint, IpcError};

const EXIT_OK: u8 = 0;
const EXIT_FAILURE: u8 = 1;
const EXIT_USAGE: u8 = 2;

const USAGE: &str = "\
Usage: nexcabd [--home <path>]
       nexcabd --version
       nexcabd --help

Options:
  --home <path>  Override the runtime home directory (NEXCAB_HOME also applies)
  --version      Print the software version and exit
  --help         Print this help and exit
";

#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};

/// Interval between shutdown checks while waiting on connections or I/O.
///
/// Signals interrupt the blocking wait immediately; this bound only limits the
/// delay of a check that races with a signal arrival. While no shutdown is
/// requested the wait simply continues, so slow legitimate requests are not
/// truncated by this interval.
#[cfg(unix)]
const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(10);

#[cfg(unix)]
static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

#[cfg(unix)]
extern "C" fn request_shutdown(_signal: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

/// Installs SIGINT and SIGTERM handlers that request a clean shutdown.
///
/// `SA_RESTART` is intentionally not set so blocked `poll` and socket calls
/// return `EINTR` and the accept wait and connection I/O observe the shutdown
/// request promptly.
#[cfg(unix)]
fn install_shutdown_handlers() {
    // SAFETY: the handler only stores into an `AtomicBool`, which is
    // async-signal-safe, and the sigaction structure is fully initialized.
    unsafe {
        let mut action: libc::sigaction = std::mem::zeroed();
        action.sa_sigaction = request_shutdown as *const () as usize;
        action.sa_flags = 0;
        libc::sigemptyset(&mut action.sa_mask);
        let _ = libc::sigaction(libc::SIGINT, &action, std::ptr::null_mut());
        let _ = libc::sigaction(libc::SIGTERM, &action, std::ptr::null_mut());
    }
}

#[cfg(unix)]
fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

enum Command {
    Run { home: Option<PathBuf> },
    Version,
    Help,
}

fn parse_args(args: &[OsString]) -> Result<Command, String> {
    let mut home: Option<PathBuf> = None;
    let mut index = 0usize;
    while index < args.len() {
        let argument = args[index].to_string_lossy();
        match argument.as_ref() {
            "--version" => return Ok(Command::Version),
            "--help" | "-h" => return Ok(Command::Help),
            "--home" => {
                index += 1;
                let Some(value) = args.get(index) else {
                    return Err("option --home requires a path value".to_owned());
                };
                if home.is_some() {
                    return Err("option --home was provided more than once".to_owned());
                }
                home = Some(PathBuf::from(value));
            }
            other if other.starts_with("--home=") => {
                if home.is_some() {
                    return Err("option --home was provided more than once".to_owned());
                }
                let value = &other["--home=".len()..];
                if value.is_empty() {
                    return Err("option --home requires a non-empty path".to_owned());
                }
                home = Some(PathBuf::from(value));
            }
            other => return Err(format!("unknown argument: {other}")),
        }
        index += 1;
    }
    Ok(Command::Run { home })
}

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    match parse_args(&args) {
        Ok(Command::Version) => {
            println!("nexcabd {}", env!("CARGO_PKG_VERSION"));
            ExitCode::from(EXIT_OK)
        }
        Ok(Command::Help) => {
            print!("{USAGE}");
            ExitCode::from(EXIT_OK)
        }
        Ok(Command::Run { home }) => run_daemon(home),
        Err(message) => {
            eprintln!("nexcabd: {message}");
            eprint!("{USAGE}");
            ExitCode::from(EXIT_USAGE)
        }
    }
}

fn run_daemon(home: Option<PathBuf>) -> ExitCode {
    #[cfg(unix)]
    install_shutdown_handlers();
    #[cfg(unix)]
    let signal_check: SignalCheck = Arc::new(shutdown_requested);
    #[cfg(not(unix))]
    let signal_check: SignalCheck = Arc::new(|| false);
    let coordinator = Arc::new(StopCoordinator::with_signal(signal_check));

    let mut runtime = match DaemonRuntime::initialize(home.as_deref()) {
        Ok(runtime) => runtime,
        Err(error) => {
            return finalize_daemon(coordinator, None, None, None, Some(error.to_string()));
        }
    };
    let endpoint = match AdminEndpoint::default_for_user() {
        Ok(endpoint) => endpoint,
        Err(error) => {
            return finalize_daemon(
                coordinator,
                Some(runtime),
                None,
                None,
                Some(error.to_string()),
            );
        }
    };
    let server =
        match AdminServer::bind_with_services(&endpoint, runtime.status(), runtime.services()) {
            Ok(server) => server,
            Err(error) => {
                return finalize_daemon(
                    coordinator,
                    Some(runtime),
                    None,
                    None,
                    Some(error.to_string()),
                );
            }
        };
    let listen_addr = runtime.gateway_listen();
    let gateway = match GatewayService::spawn(
        listen_addr,
        runtime.gateway_routes(),
        Arc::clone(&coordinator),
    ) {
        Ok(gateway) => gateway,
        Err(error) => {
            coordinator.request_stop(StopCause::StartupFailure);
            return finalize_daemon(coordinator, Some(runtime), Some(server), None, Some(error));
        }
    };
    let actual_addr = match gateway.wait_ready(GATEWAY_STARTUP_TIMEOUT) {
        Ok(address) => address,
        Err(error) => {
            coordinator.request_stop(StopCause::StartupFailure);
            return finalize_daemon(
                coordinator,
                Some(runtime),
                Some(server),
                Some(gateway),
                Some(error),
            );
        }
    };
    // Never accept a late ready success after stop was already observed.
    if coordinator.observe_stop(StopCause::StartupFailure) || coordinator.thread_exited() {
        coordinator.request_stop(StopCause::StartupFailure);
        return finalize_daemon(
            coordinator,
            Some(runtime),
            Some(server),
            Some(gateway),
            Some("gateway stopped before startup completed".to_owned()),
        );
    }
    let pid = std::process::id();
    if let Err(error) = runtime.log_info_flush(&format!(
        "gateway listening: http://{actual_addr} pid={pid}"
    )) {
        coordinator.mark_failure(FAILURE_LOG_FLUSH);
        coordinator.request_stop(StopCause::StartupFailure);
        return finalize_daemon(
            coordinator,
            Some(runtime),
            Some(server),
            Some(gateway),
            Some(format!("failed to flush gateway startup log: {error}")),
        );
    }
    if let Err(error) = runtime.log_info_flush(&format!("admin endpoint listening: {endpoint}")) {
        coordinator.mark_failure(FAILURE_LOG_FLUSH);
        coordinator.request_stop(StopCause::StartupFailure);
        return finalize_daemon(
            coordinator,
            Some(runtime),
            Some(server),
            Some(gateway),
            Some(format!("failed to flush admin startup log: {error}")),
        );
    }

    // Do not accept a late success after stop was already observed.
    if !coordinator.observe_stop(StopCause::GatewayFailed) {
        serve_loop(&mut runtime, &server, &gateway, &coordinator);
    }
    finalize_daemon(
        coordinator,
        Some(runtime),
        Some(server),
        Some(gateway),
        None,
    )
}

fn serve_loop(
    runtime: &mut DaemonRuntime,
    server: &AdminServer,
    gateway: &GatewayService,
    coordinator: &Arc<StopCoordinator>,
) {
    loop {
        if coordinator.observe_stop(StopCause::GatewayFailed)
            || coordinator.thread_exited()
            || gateway.is_finished()
        {
            return;
        }
        match accept_and_serve(server, coordinator, gateway) {
            Ok(_answered) => {}
            Err(ServeError::Ipc(IpcError::Io(error)))
                if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error @ ServeError::Ipc(_)) => {
                coordinator.request_stop(StopCause::AdminFailure);
                let message = format!("admin listener failure: {error}");
                let _ = runtime.log_warn(&message);
                return;
            }
            Err(error) => {
                if coordinator.observe_stop(StopCause::GatewayFailed)
                    || coordinator.thread_exited()
                    || gateway.is_finished()
                {
                    return;
                }
                let _ = runtime.log_warn(&format!("admin connection error: {error}"));
            }
        }
    }
}

/// Unified resource release path for startup failures and normal/failure stops.
/// Resources are options so uncreated pieces are skipped, the gateway thread is
/// joined exactly once before releasing the admin endpoint and storage/log,
/// and all failure causes/bits are preserved in diagnostics and exit status.
fn finalize_daemon(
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
    if joined_gateway && deadline_exceeded(join_returned_at, thread_target_for(t0)) {
        coordinator.mark_failure(FAILURE_THREAD_TARGET);
    }

    let join_returned_elapsed = elapsed_since(t0, join_returned_at);
    let task_collect_deadline = task_collection_deadline_for(t0);
    let thread_target = thread_target_for(t0);
    let total_deadline = total_deadline_for(t0);
    let failure_summary = format!(
        "first_cause={} failures={} t0_to_join_returned={:?} thread_target={:?} task_collect_deadline={:?} total_deadline={:?} task_count_after_join={} runtime_dropped_at_t0={:?}",
        coordinator
            .first_cause()
            .map(StopCause::as_str)
            .unwrap_or("none"),
        coordinator.failure_names(),
        join_returned_elapsed,
        thread_target.saturating_duration_since(t0),
        task_collect_deadline.saturating_duration_since(t0),
        total_deadline.saturating_duration_since(t0),
        active_tasks_after_join,
        runtime_dropped_at,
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
            "gateway shutdown sequence: {failure_summary} listener_closed={:?} tasks_collected={:?}",
            gateway_outcome
                .as_ref()
                .and_then(|outcome| outcome.listener_closed_at),
            gateway_outcome
                .as_ref()
                .and_then(|outcome| outcome.tasks_collected_at),
        ));
    }

    // Release only this process's admin listener/endpoint, then storage and log.
    let had_admin_server = server.is_some();
    drop(server.take());
    let admin_released_at = Instant::now();
    if had_admin_server {
        if let Some(diagnostics) = runtime.as_mut() {
            let _ = diagnostics.log_info_flush("shutdown: admin endpoint released");
        }
    }
    let mut shutdown_error = None;
    if let Some(mut runtime) = runtime.take() {
        if let Err(error) = runtime.shutdown() {
            coordinator.mark_failure(FAILURE_CLEANUP);
            shutdown_error = Some(format!("runtime shutdown failed: {error}"));
        }
    }
    let released_at = Instant::now();
    let total_overrun = if joined_gateway {
        deadline_exceeded(released_at, total_deadline)
    } else {
        false
    };
    if total_overrun {
        coordinator.mark_failure(FAILURE_TOTAL_BUDGET);
    }
    let exit_ok = !coordinator.has_failure()
        && coordinator.first_cause() == Some(StopCause::Signal)
        && !total_overrun;
    for message in failure_messages {
        eprintln!("nexcabd: {message}");
    }
    if coordinator.has_failure() && startup_failure.is_none() {
        eprintln!(
            "nexcabd: gateway shutdown budget: {failure_summary} admin_released_at_t0={:?} released_at_t0={:?}",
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
    if exit_ok {
        ExitCode::from(EXIT_OK)
    } else {
        ExitCode::from(EXIT_FAILURE)
    }
}

/// Waits for one connection with a short poll interval on Unix, then serves it
/// through an interruptible stream wrapper whose predicate checks the shared
/// stop record, signal, failure bits, thread exit and join completion.
#[cfg(unix)]
fn accept_and_serve(
    server: &AdminServer,
    coordinator: &Arc<StopCoordinator>,
    gateway: &GatewayService,
) -> Result<Option<usize>, ServeError> {
    let Some(stream) = server.accept_timeout(SHUTDOWN_POLL_INTERVAL)? else {
        return Ok(None);
    };
    if coordinator.observe_stop(StopCause::GatewayFailed)
        || coordinator.thread_exited()
        || gateway.is_finished()
    {
        return Ok(None);
    }
    stream.set_nonblocking(true).map_err(ServeError::Ipc)?;
    let coordinator = Arc::clone(coordinator);
    let requested = move || {
        coordinator.observe_stop(StopCause::GatewayFailed)
            || coordinator.thread_exited()
            || coordinator.has_failure()
            || coordinator.is_stopped()
            || gateway.is_finished()
    };
    let mut stream = ShutdownAwareStream::new(stream, requested, SHUTDOWN_POLL_INTERVAL);
    server.serve_connection(&mut stream).map(Some)
}

#[cfg(not(unix))]
fn accept_and_serve(
    server: &AdminServer,
    _coordinator: &Arc<StopCoordinator>,
    _gateway: &GatewayService,
) -> Result<Option<usize>, ServeError> {
    server.serve_one().map(Some)
}
