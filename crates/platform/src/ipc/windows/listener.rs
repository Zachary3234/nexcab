//! Named pipe listener, accept paths, and pipe instance creation.

use std::io;
use std::sync::Mutex;
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};

use super::cancellation::{PendingSpec, wait_pending};
use super::handle::OwnedHandle;
use super::overlapped::{Operation, WaitOutcome, is_disconnect_code, last_os_code};
use super::security::current_user_security_descriptor;
use super::stream::{CancelableServerStream, IpcStream, connect_blocking};
use crate::ipc::{AdminEndpoint, IpcError, PendingObserver, PendingOperationKind};

const PIPE_NAME_PREFIX: &str = r"\\.\pipe\";
/// Time to wait for a free pipe instance before reporting the endpoint as busy.
pub(super) const PIPE_BUSY_WAIT_MS: u32 = 1_000;
const PIPE_BUFFER_BYTES: u32 = 4_096;

/// Listening endpoint for the local administration plane.
#[derive(Debug)]
pub struct IpcListener {
    endpoint: AdminEndpoint,
    name: Vec<u16>,
    pending: Mutex<Option<OwnedHandle>>,
}

impl IpcListener {
    /// Claims the named pipe and prepares the first server instance.
    pub fn bind(endpoint: &AdminEndpoint) -> Result<Self, IpcError> {
        let name = wide_pipe_name(endpoint)?;
        let first_instance =
            create_pipe_instance(&name, true).map_err(|error| match last_error_code(&error) {
                Some(ERROR_ACCESS_DENIED) => IpcError::EndpointInUse,
                _ => IpcError::Io(error),
            })?;
        Ok(Self {
            endpoint: endpoint.clone(),
            name,
            pending: Mutex::new(Some(first_instance)),
        })
    }

    /// Returns the endpoint this listener is bound to.
    pub fn endpoint(&self) -> &AdminEndpoint {
        &self.endpoint
    }

    /// Waits for one local client connection.
    pub fn accept(&self) -> Result<IpcStream, IpcError> {
        let handle = take_or_create_instance(&self.pending, &self.name)?;
        connect_blocking(&handle).map_err(IpcError::Io)?;
        Ok(IpcStream {
            handle,
            is_server: true,
        })
    }

    /// Waits for one local client connection while polling `should_stop`.
    ///
    /// Returns `Ok(None)` when the stop predicate was observed before a
    /// connection was dispatched; the connection handle is closed without
    /// flushing or disconnecting. A real pipe, wait or cancellation failure is
    /// returned as an error and must be reported by the caller.
    #[cfg(windows)]
    pub fn accept_cancelable<F: Fn() -> bool>(
        &self,
        should_stop: F,
        poll_interval: Duration,
    ) -> Result<Option<CancelableServerStream<F>>, IpcError> {
        self.accept_cancelable_observed(should_stop, poll_interval, None)
    }

    /// Windows cancelable accept with an optional test-build operation observer.
    #[cfg(windows)]
    pub fn accept_cancelable_observed<F: Fn() -> bool>(
        &self,
        should_stop: F,
        poll_interval: Duration,
        observer: Option<PendingObserver>,
    ) -> Result<Option<CancelableServerStream<F>>, IpcError> {
        if should_stop() {
            return Ok(None);
        }
        let handle = take_or_create_instance(&self.pending, &self.name)?;
        if should_stop() {
            drop(handle);
            return Ok(None);
        }
        let mut operation = Operation::new().map_err(IpcError::Io)?;
        let connected = unsafe { ConnectNamedPipe(handle.0, &mut *operation.overlapped) };
        let connected = if connected != 0 {
            true
        } else {
            let code = last_os_code();
            match code {
                ERROR_PIPE_CONNECTED => true,
                ERROR_IO_PENDING => {
                    match wait_pending(
                        handle.0,
                        operation,
                        PendingSpec {
                            kind: PendingOperationKind::Accept,
                            requested: 0,
                            observer: observer.clone(),
                        },
                        &should_stop,
                        poll_interval,
                    ) {
                        WaitOutcome::Stopped => {
                            drop(handle);
                            return Ok(None);
                        }
                        WaitOutcome::Fatal(error) => return Err(IpcError::Io(error)),
                        WaitOutcome::Completed { code: 0, .. } => true,
                        WaitOutcome::Completed {
                            code: ERROR_PIPE_CONNECTED,
                            ..
                        } => true,
                        WaitOutcome::Completed { code, .. } if is_disconnect_code(code) => {
                            // The client disconnected before accept completed;
                            // this is limited to that client and must not fail
                            // the listener.
                            drop(handle);
                            return Ok(None);
                        }
                        WaitOutcome::Completed { code, .. } => {
                            return Err(IpcError::Io(io::Error::from_raw_os_error(code as i32)));
                        }
                    }
                }
                other if is_disconnect_code(other) => {
                    // ConnectNamedPipe reports a client that connected and
                    // closed before the call as ERROR_NO_DATA (or a related
                    // disconnect code); discard this instance and keep serving.
                    drop(handle);
                    return Ok(None);
                }
                other => return Err(IpcError::Io(io::Error::from_raw_os_error(other as i32))),
            }
        };
        if !connected {
            drop(handle);
            return Ok(None);
        }
        if should_stop() {
            // Stop wins over a connection that completed concurrently; the
            // request is not dispatched.
            drop(handle);
            return Ok(None);
        }
        Ok(Some(CancelableServerStream {
            handle,
            should_stop,
            poll_interval,
            pending_observer: observer,
        }))
    }
}

fn take_or_create_instance(
    pending: &Mutex<Option<OwnedHandle>>,
    name: &[u16],
) -> Result<OwnedHandle, IpcError> {
    let mut pending = pending
        .lock()
        .expect("admin listener pending instance lock poisoned");
    match pending.take() {
        Some(handle) => {
            // Prepare the next listening instance before serving this one so a
            // sequential reconnect never observes the pipe name as missing.
            let next = create_pipe_instance(name, false).map_err(IpcError::Io)?;
            *pending = Some(next);
            Ok(handle)
        }
        None => create_pipe_instance(name, false).map_err(IpcError::Io),
    }
}

pub(super) fn wide_pipe_name(endpoint: &AdminEndpoint) -> Result<Vec<u16>, IpcError> {
    let pipe_path = endpoint.as_pipe_path();
    let Some(name) = pipe_path.strip_prefix(PIPE_NAME_PREFIX) else {
        return Err(IpcError::InvalidEndpoint(format!(
            "named pipe path must start with {PIPE_NAME_PREFIX}: {pipe_path}"
        )));
    };
    if name.is_empty() {
        return Err(IpcError::InvalidEndpoint(
            "named pipe name must not be empty".to_owned(),
        ));
    }
    let mut wide: Vec<u16> = pipe_path.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

pub(super) fn create_pipe_instance(name: &[u16], first_instance: bool) -> io::Result<OwnedHandle> {
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    let descriptor = current_user_security_descriptor()?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>())
            .expect("SECURITY_ATTRIBUTES size fits in u32"),
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            open_mode,
            pipe_mode,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            &attributes,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        Ok(OwnedHandle(handle))
    }
}

pub(super) fn last_error_code(error: &io::Error) -> Option<u32> {
    error.raw_os_error().map(|code| code as u32)
}
