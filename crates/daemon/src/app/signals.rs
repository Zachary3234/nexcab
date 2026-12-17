//! Process signal and console event handling for shutdown requests.

#[cfg(windows)]
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
#[cfg(unix)]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

/// Interval between shutdown checks while waiting on connections or I/O.
///
/// Signals interrupt the blocking wait immediately; this bound only limits the
/// delay of a check that races with a signal arrival. While no shutdown is
/// requested the wait simply continues, so slow legitimate requests are not
/// truncated by this interval.
pub(super) const SHUTDOWN_POLL_INTERVAL: Duration = Duration::from_millis(10);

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
pub(super) fn install_shutdown_handlers() {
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
pub(super) fn shutdown_requested() -> bool {
    SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

#[cfg(windows)]
mod windows_console {
    use std::ffi::c_void;

    pub type Bool = i32;
    pub type Handle = *mut c_void;
    pub const CTRL_C_EVENT: u32 = 0;
    pub const CTRL_BREAK_EVENT: u32 = 1;

    #[link(name = "kernel32")]
    unsafe extern "system" {
        pub fn SetConsoleCtrlHandler(
            handler: Option<unsafe extern "system" fn(u32) -> Bool>,
            add: Bool,
        ) -> Bool;
        pub fn GetConsoleWindow() -> Handle;
        pub fn GetTickCount64() -> u64;
    }
}

#[cfg(windows)]
static CONSOLE_SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);
#[cfg(windows)]
static CONSOLE_HANDLER_CALLS: AtomicUsize = AtomicUsize::new(0);
#[cfg(windows)]
static CONSOLE_FIRST_REQUEST_TICK: AtomicU64 = AtomicU64::new(0);

/// Console control handler: only records into process-static atomics and
/// returns TRUE for CTRL_C_EVENT/CTRL_BREAK_EVENT; other events return FALSE
/// so default handling is preserved.
#[cfg(windows)]
unsafe extern "system" fn console_ctrl_handler(ctrl_type: u32) -> windows_console::Bool {
    match ctrl_type {
        windows_console::CTRL_C_EVENT | windows_console::CTRL_BREAK_EVENT => {
            let tick = unsafe { windows_console::GetTickCount64() };
            let _ = CONSOLE_FIRST_REQUEST_TICK.compare_exchange(
                0,
                tick,
                Ordering::SeqCst,
                Ordering::SeqCst,
            );
            CONSOLE_HANDLER_CALLS.fetch_add(1, Ordering::SeqCst);
            CONSOLE_SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
            1
        }
        _ => 0,
    }
}

#[cfg(windows)]
pub(super) fn install_shutdown_handlers() -> Result<(), String> {
    let console = unsafe { windows_console::GetConsoleWindow() };
    if console.is_null() {
        return Err(
            "no console attached: Windows graceful shutdown needs a console control handler;              start nexcabd attached to a console"
                .to_owned(),
        );
    }
    // A process started with CREATE_NEW_PROCESS_GROUP inherits CTRL+C as
    // ignored; clear that flag before installing the handler so both
    // CTRL_BREAK_EVENT and CTRL_C_EVENT reach it.
    let restored = unsafe { windows_console::SetConsoleCtrlHandler(None, 0) };
    if restored == 0 {
        let error = std::io::Error::last_os_error();
        return Err(format!(
            "SetConsoleCtrlHandler could not re-enable CTRL+C: {error} (OS error {})",
            error.raw_os_error().unwrap_or(0)
        ));
    }
    let registered =
        unsafe { windows_console::SetConsoleCtrlHandler(Some(console_ctrl_handler), 1) };
    if registered == 0 {
        let error = std::io::Error::last_os_error();
        return Err(format!(
            "SetConsoleCtrlHandler registration failed: {error} (OS error {})",
            error.raw_os_error().unwrap_or(0)
        ));
    }
    Ok(())
}

#[cfg(windows)]
pub(super) fn shutdown_requested() -> bool {
    CONSOLE_SHUTDOWN_REQUESTED.load(Ordering::SeqCst)
}

#[cfg(windows)]
pub(super) fn shutdown_event_stats() -> String {
    let calls = CONSOLE_HANDLER_CALLS.load(Ordering::SeqCst);
    let first = CONSOLE_FIRST_REQUEST_TICK.load(Ordering::SeqCst);
    let mut stats = format!("handler_calls={calls}");
    if first != 0 {
        let now = unsafe { windows_console::GetTickCount64() };
        stats.push_str(&format!(
            " request_to_observe_ms={}",
            now.saturating_sub(first)
        ));
    }
    stats
}

#[cfg(unix)]
pub(super) fn shutdown_event_stats() -> String {
    String::new()
}
