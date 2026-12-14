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

use nexcab_daemon::admin::{AdminServer, ServeError};
use nexcab_daemon::runtime::DaemonRuntime;
#[cfg(unix)]
use nexcab_platform::IpcStream;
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
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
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
    let server = match AdminServer::bind(&endpoint, runtime.status()) {
        Ok(server) => server,
        Err(error) => {
            eprintln!("nexcabd: {error}");
            let _ = runtime.shutdown();
            return ExitCode::from(EXIT_FAILURE);
        }
    };
    if let Err(error) = runtime.log_info(&format!("admin endpoint listening: {endpoint}")) {
        eprintln!("nexcabd: {error}");
        drop(server);
        let _ = runtime.shutdown();
        return ExitCode::from(EXIT_FAILURE);
    }

    let serve_result = serve_loop(&mut runtime, &server);
    drop(server);
    let shutdown_result = runtime.shutdown();
    match (serve_result, shutdown_result) {
        (Some(error), _) => {
            eprintln!("nexcabd: {error}");
            ExitCode::from(EXIT_FAILURE)
        }
        (None, Err(error)) => {
            eprintln!("nexcabd: {error}");
            ExitCode::from(EXIT_FAILURE)
        }
        (None, Ok(())) => ExitCode::from(EXIT_OK),
    }
}

/// Serves management connections until a shutdown is requested.
///
/// Returns `Some(message)` when the listener failed and the daemon must stop.
/// Errors confined to one client connection are logged and do not stop the
/// daemon.
fn serve_loop(runtime: &mut DaemonRuntime, server: &AdminServer) -> Option<String> {
    loop {
        if shutdown_requested() {
            return None;
        }
        match accept_and_serve(server) {
            Ok(_answered) => {}
            Err(ServeError::Ipc(IpcError::Io(error)))
                if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(error @ ServeError::Ipc(_)) => {
                let _ = runtime.log_warn(&format!("admin listener failure: {error}"));
                return Some(format!("admin listener failure: {error}"));
            }
            Err(error) => {
                if shutdown_requested() {
                    return None;
                }
                let _ = runtime.log_warn(&format!("admin connection error: {error}"));
            }
        }
    }
}

/// Waits for one connection with a short poll interval on Unix, then serves it
/// through an interruptible stream wrapper so a shutdown request is observed
/// during connection reads and writes as well. On other platforms it blocks in
/// the platform accept call.
#[cfg(unix)]
fn accept_and_serve(server: &AdminServer) -> Result<Option<usize>, ServeError> {
    let Some(stream) = server.accept_timeout(SHUTDOWN_POLL_INTERVAL)? else {
        return Ok(None);
    };
    let mut stream = ShutdownAwareStream::new(stream).map_err(ServeError::Ipc)?;
    server.serve_connection(&mut stream).map(Some)
}

#[cfg(not(unix))]
fn accept_and_serve(server: &AdminServer) -> Result<Option<usize>, ServeError> {
    server.serve_one().map(Some)
}

/// Stream wrapper that aborts blocked reads and writes once a shutdown is
/// requested.
///
/// The underlying socket is switched to non-blocking mode so each `read` or
/// `write` that would block falls back to waiting on `poll` with a bounded
/// re-check interval. The wrapper never fails an ordinary slow client: a poll
/// timeout while no shutdown is requested loops and keeps waiting, and partial
/// frames stay open until the client completes them or closes the stream.
#[cfg(unix)]
struct ShutdownAwareStream {
    inner: IpcStream,
}

#[cfg(unix)]
impl ShutdownAwareStream {
    fn new(inner: IpcStream) -> Result<Self, IpcError> {
        inner.set_nonblocking(true)?;
        Ok(Self { inner })
    }

    fn check_shutdown() -> io::Result<()> {
        if shutdown_requested() {
            Err(io::Error::other("daemon shutdown requested"))
        } else {
            Ok(())
        }
    }
}

#[cfg(unix)]
impl Read for ShutdownAwareStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        loop {
            match self.inner.read(buffer) {
                Ok(count) => return Ok(count),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    Self::check_shutdown()?;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    Self::check_shutdown()?;
                    self.inner
                        .wait_readable(SHUTDOWN_POLL_INTERVAL)
                        .map_err(io::Error::other)?;
                }
                Err(error) => return Err(error),
            }
        }
    }
}

#[cfg(unix)]
impl Write for ShutdownAwareStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        loop {
            match self.inner.write(buffer) {
                Ok(count) => return Ok(count),
                Err(error) if error.kind() == io::ErrorKind::Interrupted => {
                    Self::check_shutdown()?;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    Self::check_shutdown()?;
                    self.inner
                        .wait_writable(SHUTDOWN_POLL_INTERVAL)
                        .map_err(io::Error::other)?;
                }
                Err(error) => return Err(error),
            }
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
