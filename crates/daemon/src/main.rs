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
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use nexcab_daemon::admin::{AdminServer, ServeError};
use nexcab_daemon::gateway::{
    DAEMON_GATEWAY_THREAD_TARGET, DAEMON_SHUTDOWN_BUDGET, GATEWAY_STARTUP_TIMEOUT, GatewayService,
    GatewayThreadExit,
};
use nexcab_daemon::runtime::DaemonRuntime;
#[cfg(unix)]
use nexcab_daemon::shutdown_stream::ShutdownAwareStream;
use nexcab_gateway::GatewayServeOutcome;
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
use std::sync::atomic::Ordering;
#[cfg(unix)]
use std::time::Duration;

/// Interval between shutdown checks while waiting on connections or I/O.
///
/// Signals interrupt the blocking wait immediately; this bound only limits the
/// delay of a check that races with a signal arrival. While no shutdown is
/// requested the wait simply continues, so slow legitimate requests are not
/// truncated by this interval.
#[cfg(unix)]
const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(50);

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

#[cfg(not(unix))]
fn shutdown_requested() -> bool {
    false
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

enum ServeStop {
    Signal,
    AdminFailure(String),
    GatewayThread(GatewayThreadExit),
}

fn run_daemon(home: Option<PathBuf>) -> ExitCode {
    #[cfg(unix)]
    install_shutdown_handlers();

    let mut runtime = match DaemonRuntime::initialize(home.as_deref()) {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("nexcabd: {error}");
            return ExitCode::from(EXIT_FAILURE);
        }
    };
    let endpoint = match AdminEndpoint::default_for_user() {
        Ok(endpoint) => endpoint,
        Err(error) => {
            eprintln!("nexcabd: {error}");
            let _ = runtime.shutdown();
            return ExitCode::from(EXIT_FAILURE);
        }
    };
    let server =
        match AdminServer::bind_with_services(&endpoint, runtime.status(), runtime.services()) {
            Ok(server) => server,
            Err(error) => {
                eprintln!("nexcabd: {error}");
                let _ = runtime.shutdown();
                return ExitCode::from(EXIT_FAILURE);
            }
        };
    let listen_addr = runtime.gateway_listen();
    let gateway_wake = Arc::new(AtomicBool::new(false));
    let mut gateway = match GatewayService::spawn(
        listen_addr,
        runtime.gateway_routes(),
        Arc::clone(&gateway_wake),
    ) {
        Ok(gateway) => gateway,
        Err(error) => {
            return fail_startup(&mut runtime, Some(server), None, error);
        }
    };
    let actual_addr = match gateway.wait_ready(GATEWAY_STARTUP_TIMEOUT) {
        Ok(address) => address,
        Err(error) => {
            return fail_startup(&mut runtime, Some(server), Some(gateway), error);
        }
    };
    let pid = std::process::id();
    if let Err(error) = runtime.log_info_flush(&format!(
        "gateway listening: http://{actual_addr} pid={pid}"
    )) {
        return fail_startup(
            &mut runtime,
            Some(server),
            Some(gateway),
            format!("failed to flush gateway startup log: {error}"),
        );
    }
    if let Err(error) = runtime.log_info_flush(&format!("admin endpoint listening: {endpoint}")) {
        return fail_startup(
            &mut runtime,
            Some(server),
            Some(gateway),
            format!("failed to flush admin startup log: {error}"),
        );
    }

    let stop_reason = serve_loop(&mut runtime, &server, &gateway, &gateway_wake);
    let was_signal_stop = matches!(stop_reason, ServeStop::Signal);
    let stop_origin = Instant::now();
    gateway.stop();
    let mut failure: Option<String> = None;
    let mut exit_code = EXIT_OK;
    let mut gateway_outcome: Option<GatewayServeOutcome> = None;
    let mut consumed_gateway_event = false;

    match stop_reason {
        ServeStop::Signal => {}
        ServeStop::AdminFailure(message) => {
            exit_code = EXIT_FAILURE;
            failure = Some(message);
        }
        ServeStop::GatewayThread(event) => {
            exit_code = EXIT_FAILURE;
            consumed_gateway_event = true;
            match event {
                GatewayThreadExit::Stopped(outcome) => {
                    let message = gateway_outcome_message(&outcome);
                    let _ = runtime.log_error(&format!("gateway thread failure: {message}"));
                    failure = Some(message);
                    gateway_outcome = Some(outcome);
                }
                GatewayThreadExit::Failed(message) => {
                    let message = format!("gateway thread failure: {message}");
                    let _ = runtime.log_error(&message);
                    failure = Some(message);
                }
            }
        }
    }

    let join_started = Instant::now();
    let join_result = gateway.join_thread();
    let thread_join_elapsed = join_started.elapsed();
    if let Err(error) = join_result {
        if failure.is_none() {
            failure = Some(error.clone());
        }
        let _ = runtime.log_error(&format!("gateway join failure: {error}"));
        exit_code = EXIT_FAILURE;
    }
    if !consumed_gateway_event {
        match gateway.take_exit() {
            Ok(event) => match event {
                GatewayThreadExit::Stopped(outcome) => {
                    if let Some(error) = outcome.listener_error.as_ref() {
                        let message = format!("gateway listener failure: {error}");
                        let _ = runtime.log_error(&message);
                        if failure.is_none() {
                            failure = Some(message);
                        }
                        exit_code = EXIT_FAILURE;
                    }
                    gateway_outcome = Some(outcome);
                }
                GatewayThreadExit::Failed(message) => {
                    let message = format!("gateway thread failure: {message}");
                    let _ = runtime.log_error(&message);
                    if failure.is_none() {
                        failure = Some(message);
                    }
                    exit_code = EXIT_FAILURE;
                }
            },
            Err(error) => {
                let _ = runtime.log_error(&format!("gateway exit error: {error}"));
                if failure.is_none() {
                    failure = Some(error);
                }
                exit_code = EXIT_FAILURE;
            }
        }
    }

    if let Some(outcome) = gateway_outcome.as_ref() {
        let diagnostic = shutdown_diagnostic(outcome, thread_join_elapsed);
        if let Some(message) = diagnostic {
            let _ = runtime.log_error(&format!("gateway shutdown budget: {message}"));
            if failure.is_none() {
                failure = Some(message);
            }
            exit_code = EXIT_FAILURE;
        }
    } else if was_signal_stop {
        let message = "gateway shutdown did not produce an exit outcome".to_owned();
        let _ = runtime.log_error(&format!("gateway shutdown budget: {message}"));
        if failure.is_none() {
            failure = Some(message);
        }
        exit_code = EXIT_FAILURE;
    }

    let pre_shutdown_elapsed = stop_origin.elapsed();
    if was_signal_stop && exit_code == EXIT_OK && pre_shutdown_elapsed > DAEMON_SHUTDOWN_BUDGET {
        let message = format!(
            "gateway shutdown exceeded total budget before release: elapsed={pre_shutdown_elapsed:?} limit={DAEMON_SHUTDOWN_BUDGET:?}"
        );
        let _ = runtime.log_error(&message);
        failure = Some(message);
        exit_code = EXIT_FAILURE;
    }

    drop(server);
    let shutdown_result = runtime.shutdown();
    let total_elapsed = stop_origin.elapsed();
    if let Err(error) = shutdown_result {
        if failure.is_none() {
            failure = Some(format!("runtime shutdown failed: {error}"));
        }
        exit_code = EXIT_FAILURE;
    }
    if was_signal_stop && total_elapsed > DAEMON_SHUTDOWN_BUDGET && exit_code == EXIT_OK {
        failure = Some(format!(
            "shutdown exceeded total budget: elapsed={total_elapsed:?} limit={DAEMON_SHUTDOWN_BUDGET:?}"
        ));
        exit_code = EXIT_FAILURE;
    }
    if let Some(message) = failure {
        eprintln!("nexcabd: {message}");
    }
    ExitCode::from(exit_code)
}

fn fail_startup(
    runtime: &mut DaemonRuntime,
    server: Option<AdminServer>,
    gateway: Option<GatewayService>,
    message: String,
) -> ExitCode {
    let _ = runtime.log_error(&format!("startup failure: {message}"));
    if let Some(mut gateway) = gateway {
        gateway.stop();
        let _ = gateway.join_thread();
    }
    drop(server);
    let _ = runtime.shutdown();
    eprintln!("nexcabd: {message}");
    ExitCode::from(EXIT_FAILURE)
}

fn gateway_outcome_message(outcome: &GatewayServeOutcome) -> String {
    if let Some(error) = outcome.listener_error.as_ref() {
        return format!("gateway listener failure: {error}");
    }
    format!(
        "gateway stopped unexpectedly: drained={} aborted={} drain_timed_out={} join_timed_out={} drain_elapsed={:?} tasks_collected_elapsed={:?}",
        outcome.drained_connections,
        outcome.aborted_connections,
        outcome.drain_timed_out,
        outcome.join_timed_out,
        outcome.drain_elapsed,
        outcome.tasks_collected_elapsed
    )
}

fn shutdown_diagnostic(
    outcome: &GatewayServeOutcome,
    thread_join_elapsed: std::time::Duration,
) -> Option<String> {
    let budget_exhausted = outcome.drain_timed_out
        || outcome.aborted_connections > 0
        || outcome.join_timed_out
        || thread_join_elapsed > DAEMON_GATEWAY_THREAD_TARGET;
    if !budget_exhausted {
        return None;
    }
    Some(format!(
        "drained={} aborted={} drain_timed_out={} join_timed_out={} drain_elapsed={:?} tasks_collected_elapsed={:?} thread_join_elapsed={:?} target={:?}",
        outcome.drained_connections,
        outcome.aborted_connections,
        outcome.drain_timed_out,
        outcome.join_timed_out,
        outcome.drain_elapsed,
        outcome.tasks_collected_elapsed,
        thread_join_elapsed,
        DAEMON_GATEWAY_THREAD_TARGET
    ))
}

/// Serves management connections until a shutdown request, listener error, or
/// dedicated gateway thread exit is observed.
fn serve_loop(
    runtime: &mut DaemonRuntime,
    server: &AdminServer,
    gateway: &GatewayService,
    gateway_wake: &Arc<AtomicBool>,
) -> ServeStop {
    loop {
        if shutdown_requested() {
            return ServeStop::Signal;
        }
        if let Some(event) = gateway.try_take_exit() {
            return ServeStop::GatewayThread(event);
        }
        match accept_and_serve(server, gateway_wake) {
            Ok(_answered) => {}
            Err(ServeError::Ipc(IpcError::Io(error)))
                if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error @ ServeError::Ipc(_)) => {
                let message = format!("admin listener failure: {error}");
                let _ = runtime.log_warn(&message);
                return ServeStop::AdminFailure(message);
            }
            Err(error) => {
                if shutdown_requested() {
                    return ServeStop::Signal;
                }
                if let Some(event) = gateway.try_take_exit() {
                    return ServeStop::GatewayThread(event);
                }
                let _ = runtime.log_warn(&format!("admin connection error: {error}"));
            }
        }
    }
}

/// Waits for one connection with a short poll interval on Unix, then serves it
/// through an interruptible stream wrapper so a shutdown request is observed
/// before every connection read and write attempt. On other platforms it
/// blocks in the platform accept call.
#[cfg(unix)]
fn accept_and_serve(
    server: &AdminServer,
    gateway_wake: &Arc<AtomicBool>,
) -> Result<Option<usize>, ServeError> {
    let Some(stream) = server.accept_timeout(SHUTDOWN_POLL_INTERVAL)? else {
        return Ok(None);
    };
    stream.set_nonblocking(true).map_err(ServeError::Ipc)?;
    let wake = Arc::clone(gateway_wake);
    let requested = move || shutdown_requested() || wake.load(Ordering::SeqCst);
    let mut stream = ShutdownAwareStream::new(stream, requested, SHUTDOWN_POLL_INTERVAL);
    server.serve_connection(&mut stream).map(Some)
}

#[cfg(not(unix))]
fn accept_and_serve(
    server: &AdminServer,
    _gateway_wake: &Arc<AtomicBool>,
) -> Result<Option<usize>, ServeError> {
    server.serve_one().map(Some)
}
