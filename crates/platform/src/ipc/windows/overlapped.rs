//! Overlapped I/O operation storage, outcome type, and shared OS code helpers.

use std::io;
use std::ptr;
use std::time::Duration;

use windows_sys::Win32::Foundation::{ERROR_BROKEN_PIPE, ERROR_NO_DATA, ERROR_PIPE_NOT_CONNECTED};
use windows_sys::Win32::System::IO::OVERLAPPED;
use windows_sys::Win32::System::Threading::CreateEventW;

use super::handle::OwnedHandle;
#[cfg(test)]
use super::test_observe;

/// One overlapped operation with its own manual-reset event.
pub(super) struct Operation {
    pub(super) event: OwnedHandle,
    pub(super) overlapped: Box<OVERLAPPED>,
}

impl Operation {
    pub(super) fn new() -> io::Result<Self> {
        let event = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if event.is_null() {
            return Err(io::Error::last_os_error());
        }
        let event = OwnedHandle(event);
        let mut overlapped: Box<OVERLAPPED> = Box::new(unsafe { std::mem::zeroed() });
        overlapped.hEvent = event.0;
        Ok(Self { event, overlapped })
    }
}

impl Drop for Operation {
    fn drop(&mut self) {
        #[cfg(test)]
        test_observe::record("operation_released");
    }
}

pub(super) enum WaitOutcome {
    /// Operation completed with `code` (0 for success) and transferred bytes.
    Completed { code: u32, transferred: u32 },
    /// Shutdown was observed and this operation was cancelled and completed.
    Stopped,
    /// A real wait, cancellation or completion failure that must be reported.
    Fatal(io::Error),
}

pub(super) fn last_os_code() -> u32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

pub(super) fn poll_milliseconds(poll_interval: Duration) -> u32 {
    let millis = poll_interval.as_millis().min(u32::MAX as u128) as u32;
    millis.max(1)
}

pub(super) fn is_disconnect_code(code: u32) -> bool {
    matches!(
        code,
        ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED
    )
}
