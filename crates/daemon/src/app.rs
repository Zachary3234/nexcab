//! Daemon application core shared by the `nexcabd` binary and test drivers.
//!
//! Runs runtime initialization, local admin binding, gateway thread startup
//! handshake, management serving, unified stop coordination and final release.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::admin::{AdminServer, ServeError};
use crate::gateway::{GATEWAY_STARTUP_TIMEOUT, GatewayService};
use crate::runtime::DaemonRuntime;
#[cfg(unix)]
use crate::shutdown_stream::ShutdownAwareStream;
use nexcab_gateway::{
    FAILURE_CLEANUP, FAILURE_DRAIN_TIMEOUT, FAILURE_LOG_FLUSH, FAILURE_TASK_COLLECT_TIMEOUT,
    FAILURE_TASKS_ABORTED, FAILURE_TASKS_REMAIN, FAILURE_THREAD_TARGET, FAILURE_TOTAL_BUDGET,
    GatewayServeOutcome, SignalCheck, StopCause, StopCoordinator, TOTAL_SHUTDOWN_BUDGET,
    assess_completion_times, deadline_exceeded, elapsed_since, task_collection_deadline_for,
    thread_target_for, total_deadline_for,
};
use nexcab_platform::{AdminEndpoint, IpcError};

const EXIT_OK: u8 = 0;
const EXIT_FAILURE: u8 = 1;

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

fn spawn_gateway(
    listen_addr: std::net::SocketAddr,
    routes: Arc<crate::gateway::RegistryRouteSource>,
    coordinator: Arc<StopCoordinator>,
) -> Result<GatewayService, String> {
    #[cfg(all(test, unix))]
    if let Some(trigger) = test_hooks::trigger_path() {
        return GatewayService::spawn_test_panic_with_trigger(
            listen_addr,
            routes,
            coordinator,
            trigger,
        );
    }
    GatewayService::spawn(listen_addr, routes, coordinator)
}

pub fn run_daemon(home: Option<PathBuf>) -> ExitCode {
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
    let gateway = match spawn_gateway(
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
            if coordinator.first_cause() == Some(StopCause::Signal) && !coordinator.has_failure() {
                return finalize_daemon(
                    coordinator,
                    Some(runtime),
                    Some(server),
                    Some(gateway),
                    None,
                );
            }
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
        if coordinator.first_cause() == Some(StopCause::Signal) && !coordinator.has_failure() {
            return finalize_daemon(
                coordinator,
                Some(runtime),
                Some(server),
                Some(gateway),
                None,
            );
        }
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
    let tasks_collected_instant = gateway_outcome
        .as_ref()
        .and_then(|outcome| outcome.tasks_collected_at)
        .map(|relative| t0 + relative);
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
    #[cfg(all(test, unix))]
    let read_calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let requested = move || {
        #[cfg(all(test, unix))]
        {
            let calls = read_calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst) + 1;
            if calls >= 2 {
                test_hooks::mark_admin_read_stage();
            }
        }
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

#[cfg(all(test, unix))]
mod test_hooks {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::OnceLock;

    #[derive(Debug, Clone)]
    pub struct Hooks {
        pub trigger: Option<PathBuf>,
        pub stage: Option<PathBuf>,
    }

    static HOOKS: OnceLock<Hooks> = OnceLock::new();

    pub fn set_hooks(hooks: Hooks) {
        let _ = HOOKS.set(hooks);
    }

    fn hooks() -> Option<&'static Hooks> {
        HOOKS.get()
    }

    pub fn trigger_path() -> Option<PathBuf> {
        hooks().and_then(|hooks| hooks.trigger.clone())
    }

    pub fn mark_admin_read_stage() {
        if let Some(path) = hooks().and_then(|hooks| hooks.stage.as_ref()) {
            if !path.exists() {
                let _ = fs::write(path, b"admin_read_entered");
            }
        }
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    use std::os::unix::net::UnixStream;
    use std::process::{Command, Stdio};
    use std::sync::mpsc;
    use std::thread;

    fn write_private_dir(path: &std::path::Path) {
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .expect("private dir");
    }

    fn write_private_file(path: &std::path::Path, content: &str) {
        std::fs::write(path, content).expect("write file");
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).expect("file perms");
    }

    fn parse_gateway_addr(log: &str, pid: u32) -> Option<std::net::SocketAddr> {
        let marker = "gateway listening: http://";
        for line in log.lines() {
            let Some(index) = line.find(marker) else {
                continue;
            };
            let rest = &line[index + "gateway listening: ".len()..];
            let mut parts = rest.split_whitespace();
            let url = parts.next()?;
            let pid_token = parts.next()?;
            let parsed_pid: u32 = pid_token.strip_prefix("pid=")?.parse().ok()?;
            if parsed_pid != pid {
                continue;
            }
            return url.strip_prefix("http://")?.parse().ok();
        }
        None
    }

    fn wait_gateway_ready(
        log_path: &std::path::Path,
        admin_socket: &std::path::Path,
        child: &mut std::process::Child,
    ) -> std::net::SocketAddr {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Ok(log) = std::fs::read_to_string(log_path) {
                if let Some(addr) = parse_gateway_addr(&log, child.id()) {
                    if admin_socket.exists() {
                        return addr;
                    }
                }
            }
            if let Ok(Some(status)) = child.try_wait() {
                panic!("child exited before gateway ready: {status}");
            }
            assert!(Instant::now() < deadline, "gateway ready timeout");
            thread::sleep(Duration::from_millis(10));
        }
    }

    fn wait_file(path: &std::path::Path, timeout: Duration) {
        let deadline = Instant::now() + timeout;
        while !path.exists() {
            assert!(
                Instant::now() < deadline,
                "file barrier timeout: {}",
                path.display()
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn wait_exit(child: &mut std::process::Child, timeout: Duration) -> std::process::ExitStatus {
        let deadline = Instant::now() + timeout;
        loop {
            if let Some(status) = child.try_wait().expect("poll child") {
                return status;
            }
            assert!(Instant::now() < deadline, "child exit timeout");
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn r04_injection_child_driver() {
        let Ok(home) = std::env::var("CAB008_R04_CHILD_HOME") else {
            return;
        };
        let trigger = std::env::var_os("CAB008_R04_TRIGGER").map(PathBuf::from);
        let stage = std::env::var_os("CAB008_R04_STAGE").map(PathBuf::from);
        let fault = std::env::var("CAB008_R04_FAULT").unwrap_or_default();
        test_hooks::set_hooks(test_hooks::Hooks {
            trigger: if fault == "panic" { trigger } else { None },
            stage,
        });
        let code = run_daemon(Some(PathBuf::from(home)));
        let success = code == ExitCode::SUCCESS;
        std::process::exit(if success { 0 } else { 1 });
    }

    #[test]
    fn r04_blocked_admin_residual_frame_with_gateway_panic_exits_cleanly() {
        let temp = tempfile::tempdir().expect("temp");
        let home = temp.path().join("home");
        write_private_dir(&home);
        write_private_dir(&home.join("services"));
        let runtime = temp.path().join("run");
        write_private_dir(&runtime);

        // Silent upstream with active gateway request.
        let upstream = std::net::TcpListener::bind("127.0.0.1:0").expect("upstream");
        let upstream_addr = upstream.local_addr().expect("upstream addr");
        let (accepted_tx, accepted_rx) = mpsc::channel();
        let (closed_tx, closed_rx) = mpsc::channel();
        thread::spawn(move || {
            if let Ok((mut stream, _)) = upstream.accept() {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                let mut buf = [0u8; 1024];
                match stream.read(&mut buf) {
                    Ok(read) if read > 0 => {
                        let _ = accepted_tx.send(());
                    }
                    _ => return,
                }
                loop {
                    match stream.read(&mut buf) {
                        Ok(0) | Err(_) => {
                            let _ = closed_tx.send(());
                            break;
                        }
                        Ok(_) => {}
                    }
                }
            }
        });
        write_private_file(
            &home.join("config.toml"),
            "[gateway]\nlisten = \"127.0.0.1:0\"\n",
        );
        write_private_file(
            &home.join("services").join("svc.toml"),
            &format!(
                "[[entries]]\nid = \"e\"\nendpoint_type = \"http_path\"\nendpoint = \"/svc/\"\nupstream = \"http://{upstream_addr}/\"\n"
            ),
        );
        let trigger = temp.path().join("trigger");
        let stage = temp.path().join("stage");
        let admin_socket = runtime.join("nexcab").join("admin.sock");
        let log_path = home.join("logs").join("nexcabd.log");
        let exe = std::env::current_exe().expect("current exe");
        let mut child = Command::new(exe)
            .arg("--exact")
            .arg("app::tests::r04_injection_child_driver")
            .arg("--nocapture")
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("CAB008_R04_CHILD_HOME", &home)
            .env("CAB008_R04_FAULT", "panic")
            .env("CAB008_R04_TRIGGER", &trigger)
            .env("CAB008_R04_STAGE", &stage)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn child driver");
        let gateway_addr = wait_gateway_ready(&log_path, &admin_socket, &mut child);

        let mut gateway_client =
            std::net::TcpStream::connect(gateway_addr).expect("connect gateway");
        gateway_client
            .write_all(b"GET /api/svc/x HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            .expect("write gateway request");
        gateway_client.flush().expect("flush gateway request");
        accepted_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("upstream accepted active request");

        // Block an admin connection on an incomplete frame (2 of 4 header bytes).
        let mut admin_client = UnixStream::connect(&admin_socket).expect("connect admin");
        admin_client
            .write_all(&[0u8, 0])
            .expect("write partial frame");
        admin_client.flush().expect("flush partial frame");
        wait_file(&stage, Duration::from_secs(3));

        // Trigger the gateway thread panic; no new admin bytes or signal are sent.
        std::fs::write(&trigger, b"go").expect("trigger gateway panic");
        let status = wait_exit(&mut child, Duration::from_secs(5));
        assert_eq!(
            status.code(),
            Some(1),
            "panic combination must exit nonzero"
        );
        let mut stderr = String::new();
        if let Some(mut pipe) = child.stderr.take() {
            let _ = pipe.read_to_string(&mut stderr);
        }
        assert!(stderr.contains("gateway shutdown budget"), "{stderr}");
        closed_rx
            .recv_timeout(Duration::from_secs(3))
            .expect("upstream connection closed");
        let mut client_tail = [0u8; 16];
        let _ = gateway_client.read(&mut client_tail);
        let log = std::fs::read_to_string(&log_path).expect("log");
        assert!(log.contains("gateway shutdown budget:"), "{log}");
        let budget_line = log
            .lines()
            .find(|line| line.contains("gateway shutdown budget:"))
            .expect("budget line");
        assert!(
            budget_line.contains("first_cause=gateway_panic"),
            "{budget_line}"
        );
        assert!(
            budget_line.contains("task_count_after_join=0"),
            "{budget_line}"
        );
        let sequence = log
            .lines()
            .find(|line| line.contains("gateway shutdown sequence:"))
            .expect("sequence line");
        assert!(sequence.contains("task_count_after_join=0"), "{sequence}");
        assert!(
            sequence.contains("runtime_dropped_at_t0=Some("),
            "{sequence}"
        );
        let budget_pos = log.find("gateway shutdown budget:").unwrap();
        let seq_pos = log.find("gateway shutdown sequence:").unwrap();
        let admin_pos = log.find("shutdown: admin endpoint released").unwrap();
        let close_pos = log.find("shutdown: closing storage and log").unwrap();
        assert!(budget_pos < seq_pos && seq_pos < admin_pos && admin_pos < close_pos);
        drop(admin_client);
        assert!(!admin_socket.exists(), "owned admin endpoint released");
        let rebound = std::net::TcpListener::bind(gateway_addr).expect("gateway port rebindable");
        drop(rebound);

        // Same home restarts cleanly and serves /api/directory.
        let mut restarted = Command::new(std::env::current_exe().expect("current exe"))
            .arg("--exact")
            .arg("app::tests::r04_injection_child_driver")
            .arg("--nocapture")
            .env("XDG_RUNTIME_DIR", &runtime)
            .env("CAB008_R04_CHILD_HOME", &home)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("restart child");
        let new_addr = wait_gateway_ready(&log_path, &admin_socket, &mut restarted);
        let mut client = std::net::TcpStream::connect(new_addr).expect("connect restarted");
        client
            .write_all(b"GET /api/directory HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n")
            .expect("write directory request");
        client.flush().expect("flush directory request");
        let mut response = Vec::new();
        client.read_to_end(&mut response).expect("read directory");
        assert!(
            String::from_utf8_lossy(&response).starts_with("HTTP/1.1 200 OK"),
            "{}",
            String::from_utf8_lossy(&response)
        );
        let pid = restarted.id() as i32;
        let sent = unsafe { libc::kill(pid, libc::SIGTERM) };
        assert_eq!(sent, 0);
        let exit = wait_exit(&mut restarted, Duration::from_secs(3));
        assert_eq!(exit.code(), Some(0), "restarted daemon clean SIGTERM exit");
    }
}
