//! Synchronous and cancelable named pipe streams and their blocking I/O helpers.

use std::io::{self, Read, Write};
use std::ptr;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_NO_DATA,
    ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED,
    GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, OPEN_EXISTING, ReadFile, WriteFile,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, DisconnectNamedPipe, GetNamedPipeServerProcessId, WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use super::cancellation::{PendingSpec, wait_blocking_operation, wait_pending};
use super::handle::OwnedHandle;
use super::listener::{PIPE_BUSY_WAIT_MS, last_error_code, wide_pipe_name};
use super::overlapped::{Operation, WaitOutcome, is_disconnect_code, last_os_code};
use crate::ipc::{
    AdminEndpoint, IpcError, PendingObserver, PendingOperationKind, fatal_ipc_error,
    shutdown_cancelled_error,
};

/// Connected local administration stream used by synchronous clients and the
/// legacy `serve_one` path.
#[derive(Debug)]
pub struct IpcStream {
    pub(super) handle: OwnedHandle,
    pub(super) is_server: bool,
}

impl IpcStream {
    /// Connects to a local administration named pipe.
    pub fn connect(endpoint: &AdminEndpoint) -> Result<Self, IpcError> {
        let name = wide_pipe_name(endpoint)?;
        let mut waited_for_instance = false;
        loop {
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    0,
                    ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                return Ok(Self {
                    handle: OwnedHandle(handle),
                    is_server: false,
                });
            }
            let error = io::Error::last_os_error();
            match last_error_code(&error) {
                Some(ERROR_FILE_NOT_FOUND) => return Err(IpcError::NotRunning),
                Some(ERROR_ACCESS_DENIED) => return Err(IpcError::AccessDenied),
                Some(ERROR_PIPE_BUSY) if !waited_for_instance => {
                    waited_for_instance = true;
                    let waited = unsafe { WaitNamedPipeW(name.as_ptr(), PIPE_BUSY_WAIT_MS) };
                    if waited == 0 {
                        return Err(IpcError::Busy);
                    }
                }
                Some(ERROR_PIPE_BUSY) => return Err(IpcError::Busy),
                _ => return Err(IpcError::Io(error)),
            }
        }
    }

    /// Queries the process ID of the server on this connected named pipe.
    pub fn server_process_id(&self) -> io::Result<u32> {
        let mut pid = 0;
        // The stream owns the pipe handle for the duration of the call.
        if unsafe { GetNamedPipeServerProcessId(self.handle.0, &mut pid) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(pid)
    }
}

impl Drop for IpcStream {
    fn drop(&mut self) {
        if self.is_server {
            unsafe {
                FlushFileBuffers(self.handle.0);
                DisconnectNamedPipe(self.handle.0);
            }
        }
    }
}

impl Read for IpcStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = u32::try_from(buffer.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "read buffer exceeds u32 length",
            )
        })?;
        if self.is_server {
            match blocking_overlapped_io(self.handle.0, buffer.as_mut_ptr(), length, false) {
                Ok(transferred) => Ok(transferred as usize),
                Err(error) => {
                    let code = error.raw_os_error().map(|value| value as u32);
                    if code.is_some_and(is_disconnect_code) {
                        Ok(0)
                    } else {
                        Err(error)
                    }
                }
            }
        } else {
            let mut read = 0u32;
            let succeeded = unsafe {
                ReadFile(
                    self.handle.0,
                    buffer.as_mut_ptr(),
                    length,
                    &mut read,
                    ptr::null_mut(),
                )
            };
            if succeeded == 0 {
                let error = io::Error::last_os_error();
                if matches!(
                    last_error_code(&error),
                    Some(ERROR_BROKEN_PIPE) | Some(ERROR_PIPE_NOT_CONNECTED)
                ) {
                    return Ok(0);
                }
                return Err(error);
            }
            Ok(read as usize)
        }
    }
}

impl Write for IpcStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let length = u32::try_from(buffer.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "write buffer exceeds u32 length",
            )
        })?;
        if self.is_server {
            match blocking_overlapped_io(self.handle.0, buffer.as_ptr() as *mut u8, length, true) {
                Ok(written) => Ok(written as usize),
                Err(error) => {
                    let code = error.raw_os_error().map(|value| value as u32);
                    if code.is_some_and(is_disconnect_code) {
                        Err(io::Error::new(io::ErrorKind::BrokenPipe, error))
                    } else {
                        Err(error)
                    }
                }
            }
        } else {
            let mut written = 0u32;
            let succeeded = unsafe {
                WriteFile(
                    self.handle.0,
                    buffer.as_ptr(),
                    length,
                    &mut written,
                    ptr::null_mut(),
                )
            };
            if succeeded == 0 {
                let error = io::Error::last_os_error();
                if matches!(
                    last_error_code(&error),
                    Some(ERROR_BROKEN_PIPE) | Some(ERROR_NO_DATA) | Some(ERROR_PIPE_NOT_CONNECTED)
                ) {
                    return Err(io::Error::new(io::ErrorKind::BrokenPipe, error));
                }
                return Err(error);
            }
            Ok(written as usize)
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Server stream used by the daemon's cancelable administration accept path.
///
/// Every read and write polls `should_stop` before issuing an overlapped
/// operation and while waiting for completion. On stop, the pending operation
/// is cancelled with `CancelIoEx` and awaited before the call returns. Dropping
/// this stream only closes the server handle; it never calls the blocking
/// `FlushFileBuffers` or `DisconnectNamedPipe`.
pub struct CancelableServerStream<F> {
    pub(super) handle: OwnedHandle,
    pub(super) should_stop: F,
    pub(super) poll_interval: Duration,
    pub(super) pending_observer: Option<PendingObserver>,
}

impl<F: Fn() -> bool> Read for CancelableServerStream<F> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if (self.should_stop)() {
            return Err(shutdown_cancelled_error());
        }
        let length = u32::try_from(buffer.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "read buffer exceeds u32 length",
            )
        })?;
        let mut operation = Operation::new().map_err(|error| {
            fatal_ipc_error(format!("CreateEventW for pipe read failed: {error}"))
        })?;
        let mut immediate = 0u32;
        let issued = unsafe {
            ReadFile(
                self.handle.0,
                buffer.as_mut_ptr(),
                length,
                &mut immediate,
                &mut *operation.overlapped,
            )
        };
        if issued != 0 {
            if (self.should_stop)() {
                return Err(shutdown_cancelled_error());
            }
            return Ok(immediate as usize);
        }
        let code = last_os_code();
        if code == ERROR_IO_PENDING {
            return match wait_pending(
                self.handle.0,
                operation,
                PendingSpec {
                    kind: PendingOperationKind::Read,
                    requested: length,
                    observer: self.pending_observer.clone(),
                },
                &self.should_stop,
                self.poll_interval,
            ) {
                WaitOutcome::Stopped => Err(shutdown_cancelled_error()),
                WaitOutcome::Fatal(error) => Err(error),
                WaitOutcome::Completed {
                    code: 0,
                    transferred,
                } => {
                    if (self.should_stop)() {
                        Err(shutdown_cancelled_error())
                    } else {
                        Ok(transferred as usize)
                    }
                }
                WaitOutcome::Completed { code, .. } if is_disconnect_code(code) => Ok(0),
                WaitOutcome::Completed { code, .. } => Err(fatal_ipc_error(format!(
                    "pending pipe read completed with unexpected OS error {code}"
                ))),
            };
        }
        if is_disconnect_code(code) {
            return Ok(0);
        }
        if code == ERROR_OPERATION_ABORTED {
            return Err(fatal_ipc_error("pipe read aborted without a stop request"));
        }
        Err(fatal_ipc_error(format!("ReadFile failed: OS error {code}")))
    }
}

impl<F: Fn() -> bool> Write for CancelableServerStream<F> {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        if (self.should_stop)() {
            return Err(shutdown_cancelled_error());
        }
        let length = u32::try_from(buffer.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "write buffer exceeds u32 length",
            )
        })?;
        let mut operation = Operation::new().map_err(|error| {
            fatal_ipc_error(format!("CreateEventW for pipe write failed: {error}"))
        })?;
        let mut immediate = 0u32;
        let issued = unsafe {
            WriteFile(
                self.handle.0,
                buffer.as_ptr(),
                length,
                &mut immediate,
                &mut *operation.overlapped,
            )
        };
        if issued != 0 {
            if (self.should_stop)() {
                return Err(shutdown_cancelled_error());
            }
            return Ok(immediate as usize);
        }
        let code = last_os_code();
        if code == ERROR_IO_PENDING {
            return match wait_pending(
                self.handle.0,
                operation,
                PendingSpec {
                    kind: PendingOperationKind::Write,
                    requested: length,
                    observer: self.pending_observer.clone(),
                },
                &self.should_stop,
                self.poll_interval,
            ) {
                WaitOutcome::Stopped => Err(shutdown_cancelled_error()),
                WaitOutcome::Fatal(error) => Err(error),
                WaitOutcome::Completed {
                    code: 0,
                    transferred,
                } => {
                    if (self.should_stop)() {
                        Err(shutdown_cancelled_error())
                    } else {
                        Ok(transferred as usize)
                    }
                }
                WaitOutcome::Completed { code, .. } if is_disconnect_code(code) => {
                    Err(io::Error::new(
                        io::ErrorKind::BrokenPipe,
                        io::Error::from_raw_os_error(code as i32),
                    ))
                }
                WaitOutcome::Completed { code, .. } => Err(fatal_ipc_error(format!(
                    "pending pipe write completed with unexpected OS error {code}"
                ))),
            };
        }
        if is_disconnect_code(code) {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                io::Error::from_raw_os_error(code as i32),
            ));
        }
        if code == ERROR_OPERATION_ABORTED {
            return Err(fatal_ipc_error("pipe write aborted without a stop request"));
        }
        Err(fatal_ipc_error(format!(
            "WriteFile failed: OS error {code}"
        )))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// Connects a server instance synchronously for the legacy `accept` path.
pub(super) fn connect_blocking(handle: &OwnedHandle) -> io::Result<()> {
    let mut wait_once =
        |object: HANDLE, milliseconds: u32| unsafe { WaitForSingleObject(object, milliseconds) };
    connect_blocking_with_wait(handle, &mut wait_once)
}

pub(super) fn connect_blocking_with_wait(
    handle: &OwnedHandle,
    wait_once: &mut dyn FnMut(HANDLE, u32) -> u32,
) -> io::Result<()> {
    let mut operation = Operation::new()?;
    let connected = unsafe { ConnectNamedPipe(handle.0, &mut *operation.overlapped) };
    if connected != 0 {
        return Ok(());
    }
    let code = last_os_code();
    match code {
        ERROR_PIPE_CONNECTED => Ok(()),
        ERROR_IO_PENDING => {
            let (final_code, _transferred) = wait_blocking_operation(
                handle.0,
                operation,
                PendingOperationKind::Accept,
                0,
                wait_once,
            )?;
            if final_code == 0 || final_code == ERROR_PIPE_CONNECTED {
                Ok(())
            } else {
                Err(io::Error::from_raw_os_error(final_code as i32))
            }
        }
        other => Err(io::Error::from_raw_os_error(other as i32)),
    }
}

/// Performs one blocking overlapped read/write for the legacy server stream.
fn blocking_overlapped_io(
    handle: HANDLE,
    pointer: *mut u8,
    length: u32,
    write: bool,
) -> io::Result<u32> {
    let mut wait_once =
        |object: HANDLE, milliseconds: u32| unsafe { WaitForSingleObject(object, milliseconds) };
    blocking_overlapped_io_with_wait(handle, pointer, length, write, &mut wait_once)
}

pub(super) fn blocking_overlapped_io_with_wait(
    handle: HANDLE,
    pointer: *mut u8,
    length: u32,
    write: bool,
    wait_once: &mut dyn FnMut(HANDLE, u32) -> u32,
) -> io::Result<u32> {
    let mut operation = Operation::new()
        .map_err(|error| fatal_ipc_error(format!("CreateEventW failed: {error}")))?;
    let mut immediate = 0u32;
    let issued = if write {
        unsafe {
            WriteFile(
                handle,
                pointer,
                length,
                &mut immediate,
                &mut *operation.overlapped,
            )
        }
    } else {
        unsafe {
            ReadFile(
                handle,
                pointer,
                length,
                &mut immediate,
                &mut *operation.overlapped,
            )
        }
    };
    if issued != 0 {
        return Ok(immediate);
    }
    let code = last_os_code();
    if code != ERROR_IO_PENDING {
        if is_disconnect_code(code) {
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        return Err(fatal_ipc_error(format!(
            "blocking pipe operation failed: OS error {code}"
        )));
    }
    let kind = if write {
        PendingOperationKind::Write
    } else {
        PendingOperationKind::Read
    };
    let (final_code, transferred) =
        wait_blocking_operation(handle, operation, kind, length, wait_once)?;
    if final_code == 0 {
        Ok(transferred)
    } else if is_disconnect_code(final_code) {
        Err(io::Error::from_raw_os_error(final_code as i32))
    } else if final_code == ERROR_OPERATION_ABORTED {
        Err(fatal_ipc_error(
            "blocking pipe operation aborted without a stop request",
        ))
    } else {
        Err(fatal_ipc_error(format!(
            "blocking pipe operation completed with unexpected OS error {final_code}"
        )))
    }
}
