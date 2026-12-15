//! Windows named pipe implementation of the local administration IPC.
//!
//! Security properties:
//! - the pipe is created with `PIPE_REJECT_REMOTE_CLIENTS`, so remote clients
//!   are rejected by the kernel and the administration plane stays local;
//! - the pipe is created with an explicit protected DACL that grants access
//!   only to the current user's SID (`D:P(A;;GA;;;<current user SID>)`), so
//!   other users on the same machine are denied instead of depending on the
//!   default token security descriptor;
//! - the first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so an
//!   already existing pipe of the same name is reported as `EndpointInUse`
//!   instead of silently sharing another server's endpoint;
//! - named pipe objects disappear when their last handle is closed, so there is
//!   no endpoint file left behind after a restart.
//!
//! All server instances are created with `FILE_FLAG_OVERLAPPED` and every
//! connect/read/write operation uses a dedicated event and `OVERLAPPED`
//! structure. `CancelableServerStream` lets the daemon server wait for I/O with
//! a stop predicate, check the predicate between operations and cancel its
//! own pending operation with `CancelIoEx` while keeping the handle,
//! `OVERLAPPED`, event and buffer alive until completion. Its drop closes only
//! the server handle: it does not call the blocking `FlushFileBuffers` or
//! `DisconnectNamedPipe`, so a complete response already written remains
//! readable by a normal client and a stalled client cannot block shutdown.

use std::io::{self, Read, Write};
use std::ptr;
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING,
    ERROR_NO_DATA, ERROR_NOT_FOUND, ERROR_OPERATION_ABORTED, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FlushFileBuffers,
    OPEN_EXISTING, PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcessToken, WaitForSingleObject,
};

use super::{
    AdminEndpoint, IpcError, PendingEvent, PendingObserver, PendingOperationKind, fatal_ipc_error,
    shutdown_cancelled_error,
};

const PIPE_NAME_PREFIX: &str = r"\\.\pipe\";
/// Time to wait for a free pipe instance before reporting the endpoint as busy.
const PIPE_BUSY_WAIT_MS: u32 = 1_000;
const PIPE_BUFFER_BYTES: u32 = 4_096;

/// Owned Windows handle that closes itself on drop.
struct OwnedHandle(HANDLE);

impl std::fmt::Debug for OwnedHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_tuple("OwnedHandle").field(&self.0).finish()
    }
}

// The handle is an owned kernel object; moving it between threads is safe, and
// safe methods require `&mut IpcStream` for reads and writes.
unsafe impl Send for OwnedHandle {}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// One overlapped operation with its own manual-reset event.
struct Operation {
    event: OwnedHandle,
    overlapped: Box<OVERLAPPED>,
}

impl Operation {
    fn new() -> io::Result<Self> {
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

#[cfg(test)]
mod test_observe {
    use std::cell::RefCell;

    thread_local! {
        static EVENTS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
    }

    pub fn clear() {
        EVENTS.with(|events| events.borrow_mut().clear());
    }

    pub fn record(event: &'static str) {
        EVENTS.with(|events| events.borrow_mut().push(event));
    }

    pub fn events() -> Vec<&'static str> {
        EVENTS.with(|events| events.borrow().clone())
    }
}

enum WaitOutcome {
    /// Operation completed with `code` (0 for success) and transferred bytes.
    Completed { code: u32, transferred: u32 },
    /// Shutdown was observed and this operation was cancelled and completed.
    Stopped,
    /// A real wait, cancellation or completion failure that must be reported.
    Fatal(io::Error),
}

struct CancelCompletion {
    cancel_code: u32,
    final_code: u32,
    transferred: u32,
}

/// Owns a pending overlapped operation and guarantees its completion is
/// confirmed before the event, `OVERLAPPED` and caller buffer can be released.
///
/// Normal completion sets `completed` after `GetOverlappedResult` returns.
/// Any other exit, including a panic while calling the stop predicate, runs
/// `Drop`, which cancels this operation (or observes an already completed one)
/// and blocks in `GetOverlappedResult` until the kernel confirms completion.
/// Only after that does the contained `Operation` drop and the caller's
/// borrow end.
static NEXT_PENDING_OPERATION_ID: AtomicU64 = AtomicU64::new(1);
static PENDING_OBSERVER_FAILURES: AtomicU64 = AtomicU64::new(0);

fn next_pending_operation_id() -> u64 {
    NEXT_PENDING_OPERATION_ID.fetch_add(1, Ordering::Relaxed)
}

/// Count of observer callbacks whose panic was isolated by the pending guard.
///
/// Test and diagnostic callers can use this to recognize observation failure
/// instead of treating missing events as a complete observation.
pub fn pending_observer_failures() -> u64 {
    PENDING_OBSERVER_FAILURES.load(Ordering::Relaxed)
}

struct PendingSpec {
    kind: PendingOperationKind,
    requested: u32,
    observer: Option<PendingObserver>,
}

struct PendingOperation {
    id: u64,
    kind: PendingOperationKind,
    handle: HANDLE,
    operation: Option<Operation>,
    completed: bool,
    observer: Option<PendingObserver>,
    observer_failed: bool,
}

impl PendingOperation {
    fn new(handle: HANDLE, operation: Operation, spec: PendingSpec) -> Self {
        let id = next_pending_operation_id();
        // Construct the guard that owns the pending operation before any
        // user-supplied observer can run. A panicking Issued callback must not
        // bypass cancellation/completion confirmation.
        let mut guard = Self {
            id,
            kind: spec.kind,
            handle,
            operation: Some(operation),
            completed: false,
            observer: spec.observer,
            observer_failed: false,
        };
        guard.notify(PendingEvent::Issued {
            id,
            kind: guard.kind,
            requested: spec.requested,
        });
        guard
    }

    /// Runs an observer callback with panic isolation. Once an observer panics
    /// its observation is marked incomplete and later lifecycle events are
    /// suppressed, so missing/short event sequences cannot look complete.
    fn notify(&mut self, event: PendingEvent) -> bool {
        if self.observer_failed {
            return false;
        }
        let Some(observer) = self.observer.as_ref() else {
            return false;
        };
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| observer(event)));
        match outcome {
            Ok(()) => true,
            Err(payload) => {
                // An arbitrary panic payload can panic again in Drop, even
                // while this guard is unwinding. Only drop known safe types.
                if !payload.is::<String>() && !payload.is::<&'static str>() {
                    std::mem::forget(payload);
                }
                self.observer_failed = true;
                PENDING_OBSERVER_FAILURES.fetch_add(1, Ordering::Relaxed);
                false
            }
        }
    }

    fn operation(&self) -> &Operation {
        self.operation
            .as_ref()
            .expect("pending operation is held until Drop releases it")
    }

    fn event_handle(&self) -> HANDLE {
        self.operation().event.0
    }

    /// Waits for final completion and records the completion when it returns.
    fn confirm_result(&mut self) -> (u32, u32) {
        let mut transferred = 0u32;
        let ok = unsafe {
            GetOverlappedResult(
                self.handle,
                &*self.operation().overlapped,
                &mut transferred,
                1,
            )
        };
        let code = if ok != 0 { 0 } else { last_os_code() };
        self.completed = true;
        #[cfg(test)]
        test_observe::record("completion_confirmed");
        let (id, kind) = (self.id, self.kind);
        self.notify(PendingEvent::Confirmed {
            id,
            kind,
            final_code: code,
            transferred,
        });
        (code, transferred)
    }

    fn cancel_and_confirm(&mut self) -> CancelCompletion {
        #[cfg(test)]
        test_observe::record("cancel_requested");
        let cancel_ok = unsafe { CancelIoEx(self.handle, &*self.operation().overlapped) };
        let cancel_code = if cancel_ok != 0 { 0 } else { last_os_code() };
        if cancel_code == ERROR_NOT_FOUND {
            #[cfg(test)]
            test_observe::record("cancel_not_found");
        } else if cancel_code != 0 {
            // Unexpected specific cancellation failure: cancel every operation
            // on this handle before confirming completion.
            let _ = unsafe { CancelIoEx(self.handle, ptr::null()) };
        }
        let (final_code, transferred) = self.confirm_result();
        CancelCompletion {
            cancel_code,
            final_code,
            transferred,
        }
    }

    fn cancel_for_stop(&mut self) -> WaitOutcome {
        let completion = self.cancel_and_confirm();
        if completion.cancel_code == 0 || completion.cancel_code == ERROR_NOT_FOUND {
            classify_stopped_code(completion.final_code, completion.transferred)
        } else {
            cancel_failure_outcome(completion.cancel_code, completion.final_code)
        }
    }

    fn abort_for_wait_failure(&mut self) -> u32 {
        self.cancel_and_confirm().final_code
    }
}

impl Drop for PendingOperation {
    fn drop(&mut self) {
        if !self.completed {
            let _ = self.cancel_and_confirm();
        }
        // Release the Operation (event/OVERLAPPED) before reporting Released.
        if let Some(operation) = self.operation.take() {
            drop(operation);
        }
        let (id, kind) = (self.id, self.kind);
        self.notify(PendingEvent::Released { id, kind });
    }
}

fn last_os_code() -> u32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

fn poll_milliseconds(poll_interval: Duration) -> u32 {
    let millis = poll_interval.as_millis().min(u32::MAX as u128) as u32;
    millis.max(1)
}

fn is_disconnect_code(code: u32) -> bool {
    matches!(
        code,
        ERROR_BROKEN_PIPE | ERROR_NO_DATA | ERROR_PIPE_NOT_CONNECTED
    )
}

/// Classifies the final result of an operation cancelled for stop.
fn classify_stopped_code(final_code: u32, transferred: u32) -> WaitOutcome {
    if final_code == 0 || final_code == ERROR_OPERATION_ABORTED {
        return WaitOutcome::Stopped;
    }
    if is_disconnect_code(final_code) {
        return WaitOutcome::Completed {
            code: final_code,
            transferred,
        };
    }
    WaitOutcome::Fatal(fatal_ipc_error(format!(
        "cancelled overlapped operation completed with unexpected OS error {final_code}"
    )))
}

/// Classifies the final result of an operation that completed normally.
fn classify_completed_code(code: u32, transferred: u32) -> WaitOutcome {
    if code == 0 || is_disconnect_code(code) {
        return WaitOutcome::Completed { code, transferred };
    }
    if code == ERROR_OPERATION_ABORTED {
        return WaitOutcome::Fatal(fatal_ipc_error(
            "overlapped operation aborted without a stop request",
        ));
    }
    WaitOutcome::Fatal(fatal_ipc_error(format!(
        "overlapped operation completed with unexpected OS error {code}"
    )))
}

/// Classifies an unexpected CancelIoEx failure as a fatal IPC error.
fn cancel_failure_outcome(cancel_code: u32, final_code: u32) -> WaitOutcome {
    WaitOutcome::Fatal(fatal_ipc_error(format!(
        "CancelIoEx failed during stop: OS error {cancel_code}; final_result={final_code}"
    )))
}

/// Classifies a WaitForSingleObject failure as a fatal IPC error.
fn wait_failure_outcome(wait_result: u32, os_error: u32, final_code: u32) -> WaitOutcome {
    let _ = WAIT_FAILED;
    WaitOutcome::Fatal(fatal_ipc_error(format!(
        "WaitForSingleObject failed: wait={wait_result} OS error={os_error}; final_result={final_code}"
    )))
}

/// Waits for a pending overlapped operation while polling the stop predicate.
///
/// When stop is observed, `CancelIoEx` targets this operation only. Both a
/// successful cancellation and a completion race (`ERROR_NOT_FOUND`) are
/// resolved through `GetOverlappedResult` before returning. A panicking
/// predicate or wait failure unwinds with `PendingOperation` still armed, so
/// its Drop cancels and confirms completion before the event, `OVERLAPPED` and
/// buffer borrow can be released.
fn wait_pending(
    handle: HANDLE,
    operation: Operation,
    spec: PendingSpec,
    should_stop: &dyn Fn() -> bool,
    poll_interval: Duration,
) -> WaitOutcome {
    let mut wait_once =
        |object: HANDLE, milliseconds: u32| unsafe { WaitForSingleObject(object, milliseconds) };
    wait_pending_with_wait(
        handle,
        operation,
        spec,
        should_stop,
        poll_interval,
        &mut wait_once,
    )
}

fn wait_pending_with_wait(
    handle: HANDLE,
    operation: Operation,
    spec: PendingSpec,
    should_stop: &dyn Fn() -> bool,
    poll_interval: Duration,
    wait_once: &mut dyn FnMut(HANDLE, u32) -> u32,
) -> WaitOutcome {
    let mut guard = PendingOperation::new(handle, operation, spec);
    let wait_ms = poll_milliseconds(poll_interval);
    loop {
        if should_stop() {
            return guard.cancel_for_stop();
        }
        let waited = wait_once(guard.event_handle(), wait_ms);
        match waited {
            WAIT_OBJECT_0 => {
                let (code, transferred) = guard.confirm_result();
                return classify_completed_code(code, transferred);
            }
            WAIT_TIMEOUT => continue,
            other => {
                let os_error = last_os_code();
                // Guard Drop also enforces cancellation/completion before
                // releasing the operation on this error path.
                let final_code = guard.abort_for_wait_failure();
                return wait_failure_outcome(other, os_error, final_code);
            }
        }
    }
}

/// Waits for a legacy synchronous overlapped operation with the same
/// cancellation-before-release guarantee on wait failure or unwind.
fn wait_blocking_operation(
    handle: HANDLE,
    operation: Operation,
    kind: PendingOperationKind,
    requested: u32,
    wait_once: &mut dyn FnMut(HANDLE, u32) -> u32,
) -> io::Result<(u32, u32)> {
    let mut guard = PendingOperation::new(
        handle,
        operation,
        PendingSpec {
            kind,
            requested,
            observer: None,
        },
    );
    let waited = wait_once(guard.event_handle(), u32::MAX);
    if waited != WAIT_OBJECT_0 {
        let os_error = last_os_code();
        let final_code = guard.abort_for_wait_failure();
        return Err(fatal_ipc_error(format!(
            "WaitForSingleObject failed for blocking pipe operation: wait={waited} OS error={os_error}; final_result={final_code}"
        )));
    }
    Ok(guard.confirm_result())
}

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

/// Connected local administration stream used by synchronous clients and the
/// legacy `serve_one` path.
#[derive(Debug)]
pub struct IpcStream {
    handle: OwnedHandle,
    is_server: bool,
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
    handle: OwnedHandle,
    should_stop: F,
    poll_interval: Duration,
    pending_observer: Option<PendingObserver>,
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
fn connect_blocking(handle: &OwnedHandle) -> io::Result<()> {
    let mut wait_once =
        |object: HANDLE, milliseconds: u32| unsafe { WaitForSingleObject(object, milliseconds) };
    connect_blocking_with_wait(handle, &mut wait_once)
}

fn connect_blocking_with_wait(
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

fn blocking_overlapped_io_with_wait(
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

fn wide_pipe_name(endpoint: &AdminEndpoint) -> Result<Vec<u16>, IpcError> {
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

fn create_pipe_instance(name: &[u16], first_instance: bool) -> io::Result<OwnedHandle> {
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

/// Owned self-relative security descriptor allocated by the Windows API.
struct OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR);

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: the descriptor was allocated by ConvertStringSecurityDescriptor...
        // and is released exactly once here.
        unsafe {
            LocalFree(self.0);
        }
    }
}

/// Builds a security descriptor whose protected DACL grants the current user full access.
///
/// The descriptor grants access only to the effective user of the daemon
/// process and does not inherit entries from the default token descriptor.
fn current_user_security_descriptor() -> io::Result<OwnedSecurityDescriptor> {
    let sid_string = current_user_sid_string()?;
    let mut sddl: Vec<u16> = "D:P(A;;GA;;;".encode_utf16().collect();
    sddl.extend(sid_string);
    sddl.push(u16::from(b')'));
    sddl.push(0);
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        )
    };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedSecurityDescriptor(descriptor))
}

/// Returns the current process token user SID as an owned UTF-16 string.
fn current_user_sid_string() -> io::Result<Vec<u16>> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo handle and the token pointer is valid for writing.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = OwnedHandle(token);

    let mut needed: u32 = 0;
    // SAFETY: a null buffer with length zero asks for the required buffer size.
    let sized = unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        if sized == 0 {
            return Err(io::Error::last_os_error());
        }
        return Err(io::Error::other("token user information size is zero"));
    }
    // Allocate pointer-sized words so the buffer is aligned for TOKEN_USER.
    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buffer = vec![0usize; words];
    // SAFETY: the buffer is `needed` bytes long and aligned for TOKEN_USER.
    let filled = unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if filled == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the token user structure starts at the beginning of the aligned buffer.
    let token_user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
    let mut raw_sid_string: *mut u16 = ptr::null_mut();
    // SAFETY: `token_user.User.Sid` points inside the buffer and `raw_sid_string` is writable.
    let converted = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut raw_sid_string) };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    let sid_string = read_wide_string(raw_sid_string);
    // SAFETY: the string was allocated by ConvertSidToStringSidW and is freed once.
    unsafe {
        LocalFree(raw_sid_string.cast());
    }
    Ok(sid_string)
}

/// Copies a NUL-terminated wide string allocation into an owned vector without the terminator.
fn read_wide_string(pointer: *const u16) -> Vec<u16> {
    let mut length = 0usize;
    // SAFETY: the caller guarantees `pointer` is a valid NUL-terminated UTF-16 string.
    unsafe {
        while *pointer.add(length) != 0 {
            length += 1;
        }
        std::slice::from_raw_parts(pointer, length).to_vec()
    }
}

fn last_error_code(error: &io::Error) -> Option<u32> {
    error.raw_os_error().map(|code| code as u32)
}

#[cfg(test)]
mod tests {
    use super::{
        CancelableServerStream, IpcListener, Operation, PendingOperation, PendingOperationKind,
        WaitOutcome, cancel_failure_outcome, connect_blocking, connect_blocking_with_wait,
        create_pipe_instance, pending_observer_failures, test_observe, wait_failure_outcome,
        wait_pending_with_wait, wide_pipe_name,
    };
    use crate::ipc::{
        AdminEndpoint, IpcStream, PendingEvent, PendingObserver, is_fatal_ipc,
        is_shutdown_cancelled, shutdown_cancelled_error,
    };
    use std::io::{Read, Write};
    use std::panic::AssertUnwindSafe;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread;
    use std::time::{Duration, Instant};
    use windows_sys::Win32::Foundation::{ERROR_IO_PENDING, WAIT_OBJECT_0};
    use windows_sys::Win32::Storage::FileSystem::ReadFile;
    use windows_sys::Win32::System::Threading::WaitForSingleObject;

    const WAIT_FAILED_RESULT: u32 = 0xffff_ffff;

    fn endpoint(label: &str) -> AdminEndpoint {
        AdminEndpoint::from_pipe_name(format!(
            "nexcab-win-unit-{}-{label}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ))
        .expect("pipe endpoint")
    }

    struct PipeFixture {
        endpoint: AdminEndpoint,
        server: super::OwnedHandle,
        client: IpcStream,
    }

    fn pipe_fixture(label: &str) -> PipeFixture {
        let endpoint = endpoint(label);
        let name = wide_pipe_name(&endpoint).expect("wide name");
        let server = create_pipe_instance(&name, true).expect("create pipe");
        let client = IpcStream::connect(&endpoint).expect("connect client");
        connect_blocking(&server).expect("connect server");
        PipeFixture {
            endpoint,
            server,
            client,
        }
    }

    fn assert_event_order(expected: &[&'static str]) {
        assert_eq!(test_observe::events(), expected);
    }

    #[test]
    fn shutdown_and_fatal_markers_are_distinct_and_not_interrupted() {
        let cancelled = shutdown_cancelled_error();
        assert!(is_shutdown_cancelled(&cancelled));
        assert!(!is_fatal_ipc(&cancelled));
        assert_ne!(cancelled.kind(), std::io::ErrorKind::Interrupted);

        let fatal = match wait_failure_outcome(0xffff_ffff, 6, 0) {
            WaitOutcome::Fatal(error) => error,
            _ => panic!("wait failure must be fatal"),
        };
        assert!(is_fatal_ipc(&fatal));
        assert!(!is_shutdown_cancelled(&fatal));

        let fatal = match cancel_failure_outcome(1, 995) {
            WaitOutcome::Fatal(error) => error,
            _ => panic!("cancel failure must be fatal"),
        };
        assert!(is_fatal_ipc(&fatal));
    }

    #[test]
    fn cancelable_stream_close_delivers_complete_response_and_rebinds() {
        let endpoint = endpoint("complete");
        let listener = IpcListener::bind(&endpoint).expect("bind listener");
        let payload: Vec<u8> = (0..40_000u32).map(|index| (index % 251) as u8).collect();
        let expected = payload.clone();
        let client_endpoint = endpoint.clone();
        let reader = thread::spawn(move || {
            let mut client = IpcStream::connect(&client_endpoint).expect("connect client");
            let mut received = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match client.read(&mut chunk) {
                    Ok(0) => break,
                    Ok(count) => received.extend_from_slice(&chunk[..count]),
                    Err(error) => panic!("client read failed: {error}"),
                }
            }
            received
        });
        let mut stream = loop {
            if let Some(stream) = listener
                .accept_cancelable(|| false, Duration::from_millis(10))
                .expect("accept cancelable")
            {
                break stream;
            }
        };
        stream.write_all(&payload).expect("write response");
        drop(stream);
        let received = reader.join().expect("client reader");
        assert_eq!(received, expected);
        drop(listener);
        let rebound = IpcListener::bind(&endpoint).expect("rebind same name");
        drop(rebound);
    }

    #[test]
    fn stalled_write_cancels_within_budget_and_releases_name() {
        let endpoint = endpoint("stalled-write");
        let listener = IpcListener::bind(&endpoint).expect("bind listener");
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let server = thread::spawn(move || {
            let mut stream: CancelableServerStream<_> = loop {
                if let Some(stream) = listener
                    .accept_cancelable(
                        {
                            let stop = Arc::clone(&thread_stop);
                            move || stop.load(Ordering::SeqCst)
                        },
                        Duration::from_millis(10),
                    )
                    .expect("accept cancelable")
                {
                    break stream;
                }
            };
            let payload = vec![0x5au8; 256 * 1024];
            let started = Instant::now();
            let result = stream.write_all(&payload);
            let elapsed = started.elapsed();
            drop(stream);
            (result, elapsed)
        });
        let client = IpcStream::connect(&endpoint).expect("connect client");
        thread::sleep(Duration::from_millis(60));
        stop.store(true, Ordering::SeqCst);
        let (result, elapsed) = server.join().expect("server thread");
        let error = result.expect_err("stalled write must be cancelled by stop");
        assert!(is_shutdown_cancelled(&error), "unexpected error: {error}");
        assert!(
            elapsed < Duration::from_millis(1_000),
            "stalled write cancellation took {elapsed:?}"
        );
        drop(client);
        let rebound = IpcListener::bind(&endpoint).expect("rebind same name");
        drop(rebound);
    }

    #[test]
    fn pending_read_of_incomplete_frame_cancels_and_releases_name() {
        let endpoint = endpoint("pending-read");
        let listener = IpcListener::bind(&endpoint).expect("bind listener");
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = Arc::clone(&stop);
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let server = thread::spawn(move || {
            let mut stream: CancelableServerStream<_> = loop {
                if let Some(stream) = listener
                    .accept_cancelable(
                        {
                            let stop = Arc::clone(&thread_stop);
                            move || stop.load(Ordering::SeqCst)
                        },
                        Duration::from_millis(10),
                    )
                    .expect("accept cancelable")
                {
                    break stream;
                }
            };
            let mut header = [0u8; 4];
            stream
                .read_exact(&mut header[..2])
                .expect("first header bytes");
            entered_tx.send(()).expect("signal entered");
            let started = Instant::now();
            let result = stream.read_exact(&mut header[2..]);
            let elapsed = started.elapsed();
            drop(stream);
            (result, elapsed)
        });
        let mut client = IpcStream::connect(&endpoint).expect("connect client");
        client.write_all(&[0u8, 0u8]).expect("write partial header");
        client.flush().expect("flush partial header");
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("entered read");
        thread::sleep(Duration::from_millis(30));
        stop.store(true, Ordering::SeqCst);
        let (result, elapsed) = server.join().expect("server thread");
        let error = result.expect_err("pending read must be cancelled by stop");
        assert!(is_shutdown_cancelled(&error), "unexpected error: {error}");
        assert!(
            elapsed < Duration::from_millis(1_000),
            "pending read cancellation took {elapsed:?}"
        );
        drop(client);
        let rebound = IpcListener::bind(&endpoint).expect("rebind same name");
        drop(rebound);
    }

    #[test]
    fn predicate_panic_cancels_and_confirms_before_release() {
        let endpoint = endpoint("predicate-panic");
        let listener = IpcListener::bind(&endpoint).expect("bind listener");
        let client = IpcStream::connect(&endpoint).expect("connect client");
        let armed = Arc::new(AtomicBool::new(false));
        let calls = Arc::new(AtomicUsize::new(0));
        let mut stream = loop {
            let armed = Arc::clone(&armed);
            let calls = Arc::clone(&calls);
            if let Some(stream) = listener
                .accept_cancelable(
                    move || {
                        if !armed.load(Ordering::SeqCst) {
                            return false;
                        }
                        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                            false
                        } else {
                            panic!("injected stop-predicate panic");
                        }
                    },
                    Duration::from_millis(10),
                )
                .expect("accept cancelable")
            {
                break stream;
            }
        };
        armed.store(true, Ordering::SeqCst);
        calls.store(0, Ordering::SeqCst);
        test_observe::clear();
        let mut buffer = [0u8; 4];
        let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let _ = stream.read(&mut buffer);
        }));
        assert!(outcome.is_err(), "predicate panic must unwind");
        assert_event_order(&[
            "cancel_requested",
            "completion_confirmed",
            "operation_released",
        ]);
        assert_eq!(buffer, [0u8; 4]);
        drop(stream);
        drop(client);
        drop(listener);
        let rebound = IpcListener::bind(&endpoint).expect("rebind same name");
        drop(rebound);
    }

    #[test]
    fn pending_wait_failure_cancels_and_confirms_before_release() {
        let fixture = pipe_fixture("wait-failure");
        let mut buffer = [0u8; 4];
        let mut operation = Operation::new().expect("operation");
        let mut immediate = 0u32;
        let issued = unsafe {
            ReadFile(
                fixture.server.0,
                buffer.as_mut_ptr(),
                4,
                &mut immediate,
                &mut *operation.overlapped,
            )
        };
        assert_eq!(issued, 0);
        assert_eq!(super::last_os_code(), ERROR_IO_PENDING);
        test_observe::clear();
        let outcome = wait_pending_with_wait(
            fixture.server.0,
            operation,
            super::PendingSpec {
                kind: PendingOperationKind::Read,
                requested: 4,
                observer: None,
            },
            &|| false,
            Duration::from_millis(20),
            &mut |_, _| WAIT_FAILED_RESULT,
        );
        match outcome {
            WaitOutcome::Fatal(error) => assert!(is_fatal_ipc(&error)),
            _ => panic!("wait failure must be fatal"),
        }
        assert_event_order(&[
            "cancel_requested",
            "completion_confirmed",
            "operation_released",
        ]);
        assert_eq!(buffer, [0u8; 4]);
        drop(fixture.client);
        drop(fixture.server);
        let rebound = IpcListener::bind(&fixture.endpoint).expect("rebind same name");
        drop(rebound);
    }

    #[test]
    fn legacy_connect_io_wait_failures_cancel_and_confirm_before_release() {
        let endpoint = endpoint("legacy-connect-wait-failure");
        let name = wide_pipe_name(&endpoint).expect("wide name");
        let server = create_pipe_instance(&name, true).expect("create pipe");
        test_observe::clear();
        let error = connect_blocking_with_wait(&server, &mut |_, _| WAIT_FAILED_RESULT)
            .expect_err("injected connect wait failure");
        assert!(is_fatal_ipc(&error), "unexpected error: {error}");
        assert_event_order(&[
            "cancel_requested",
            "completion_confirmed",
            "operation_released",
        ]);
        drop(server);

        let fixture = pipe_fixture("legacy-io-wait-failure");
        let mut buffer = [0u8; 4];
        test_observe::clear();
        let error = super::blocking_overlapped_io_with_wait(
            fixture.server.0,
            buffer.as_mut_ptr(),
            4,
            false,
            &mut |_, _| WAIT_FAILED_RESULT,
        )
        .expect_err("injected I/O wait failure");
        assert!(is_fatal_ipc(&error), "unexpected error: {error}");
        assert_event_order(&[
            "cancel_requested",
            "completion_confirmed",
            "operation_released",
        ]);
        drop(fixture.client);
        drop(fixture.server);
        let rebound = IpcListener::bind(&fixture.endpoint).expect("rebind same name");
        drop(rebound);
    }

    #[test]
    fn completed_operation_race_resolves_as_stopped_success() {
        let fixture = pipe_fixture("completion-race");
        let mut buffer = [0u8; 4];
        let mut operation = Operation::new().expect("operation");
        let mut immediate = 0u32;
        let issued = unsafe {
            ReadFile(
                fixture.server.0,
                buffer.as_mut_ptr(),
                4,
                &mut immediate,
                &mut *operation.overlapped,
            )
        };
        assert_eq!(issued, 0);
        assert_eq!(super::last_os_code(), ERROR_IO_PENDING);
        let mut client = fixture.client;
        client.write_all(&[1u8, 2, 3, 4]).expect("write bytes");
        client.flush().expect("flush bytes");
        let waited = unsafe { WaitForSingleObject(operation.event.0, 2_000) };
        assert_eq!(waited, WAIT_OBJECT_0);
        test_observe::clear();
        let mut guard = PendingOperation::new(
            fixture.server.0,
            operation,
            super::PendingSpec {
                kind: PendingOperationKind::Read,
                requested: 4,
                observer: None,
            },
        );
        let outcome = guard.cancel_for_stop();
        assert!(matches!(outcome, WaitOutcome::Stopped));
        assert_eq!(
            test_observe::events(),
            vec![
                "cancel_requested",
                "cancel_not_found",
                "completion_confirmed"
            ]
        );
        drop(guard);
        assert_event_order(&[
            "cancel_requested",
            "cancel_not_found",
            "completion_confirmed",
            "operation_released",
        ]);
        drop(client);
        drop(fixture.server);
        let rebound = IpcListener::bind(&fixture.endpoint).expect("rebind same name");
        drop(rebound);
    }

    fn pending_event_name(event: PendingEvent) -> &'static str {
        match event {
            PendingEvent::Issued { .. } => "issued",
            PendingEvent::Confirmed { .. } => "confirmed",
            PendingEvent::Released { .. } => "released",
        }
    }

    // Serialize process-wide counter snapshots across both fault matrices.
    static OBSERVER_TEST_LOCK: Mutex<()> = Mutex::new(());
    struct PanickingPayload;
    impl Drop for PanickingPayload {
        fn drop(&mut self) {
            panic!("observer payload must not be dropped");
        }
    }

    fn panicking_observer(
        custom: bool,
        target: &'static str,
    ) -> (PendingObserver, Arc<Mutex<Vec<&'static str>>>) {
        let recorded = Arc::new(Mutex::new(Vec::new()));
        let recorded_for_observer = Arc::clone(&recorded);
        let observer: PendingObserver = Arc::new(move |event| {
            let name = pending_event_name(event);
            recorded_for_observer.lock().unwrap().push(name);
            if name == target {
                if custom {
                    std::panic::panic_any(PanickingPayload);
                }
                panic!("injected observer panic at {name}");
            }
        });
        (observer, recorded)
    }

    #[test]
    fn observer_panic_at_each_stage_is_isolated_and_preserves_cleanup_order() {
        let _serial = OBSERVER_TEST_LOCK.lock().unwrap();
        for custom in [false, true] {
            for target in ["issued", "confirmed", "released"] {
                let fixture = pipe_fixture(&format!("observer-panic-{target}"));
                let (observer, recorded) = panicking_observer(custom, target);
                let failures_before = pending_observer_failures();
                test_observe::clear();
                let spec = super::PendingSpec {
                    kind: PendingOperationKind::Read,
                    requested: 4,
                    observer: Some(observer),
                };
                let mut buffer = [0u8; 4];
                let submitted = buffer.as_mut_ptr();
                let mut operation = Operation::new().expect("operation");
                let mut immediate = 0u32;
                // SAFETY: The same stack slot stays live and untouched until
                // the guard confirms completion, including on assertion unwind.
                let issued = unsafe {
                    ReadFile(
                        fixture.server.0,
                        submitted,
                        4,
                        &mut immediate,
                        &mut *operation.overlapped,
                    )
                };
                if issued != 0 || super::last_os_code() != ERROR_IO_PENDING {
                    panic!("expected a pending read");
                }
                let mut guard = PendingOperation::new(fixture.server.0, operation, spec);
                assert_eq!(*recorded.lock().unwrap(), vec!["issued"]);
                assert_eq!(
                    pending_observer_failures(),
                    failures_before + u64::from(target == "issued")
                );
                let outcome = guard.cancel_for_stop();
                assert!(matches!(outcome, WaitOutcome::Stopped));
                drop(guard);
                assert_eq!(submitted, buffer.as_mut_ptr());
                assert_eq!(buffer, [0; 4]);
                let expected: Vec<&'static str> = match target {
                    "issued" => vec!["issued"],
                    "confirmed" => vec!["issued", "confirmed"],
                    _ => vec!["issued", "confirmed", "released"],
                };
                assert_eq!(*recorded.lock().unwrap(), expected, "target={target}");
                assert_eq!(
                    pending_observer_failures(),
                    failures_before + 1,
                    "target={target}"
                );
                assert_event_order(&[
                    "cancel_requested",
                    "completion_confirmed",
                    "operation_released",
                ]);
                drop(fixture.client);
                drop(fixture.server);
                let rebound = IpcListener::bind(&fixture.endpoint).expect("rebind same name");
                drop(rebound);
            }
        }
    }

    #[test]
    fn predicate_unwind_with_panicking_observer_confirms_releases_and_rebinds() {
        let _serial = OBSERVER_TEST_LOCK.lock().unwrap();
        for custom in [false, true] {
            for target in ["issued", "confirmed", "released"] {
                let endpoint = endpoint(&format!("predicate-observer-panic-{target}"));
                let listener = IpcListener::bind(&endpoint).expect("bind listener");
                let client = IpcStream::connect(&endpoint).expect("connect client");
                let armed = Arc::new(AtomicBool::new(false));
                let calls = Arc::new(AtomicUsize::new(0));
                let (observer, recorded) = panicking_observer(custom, target);
                let mut stream = loop {
                    let armed = Arc::clone(&armed);
                    let calls = Arc::clone(&calls);
                    if let Some(stream) = listener
                        .accept_cancelable_observed(
                            move || {
                                if !armed.load(Ordering::SeqCst) {
                                    return false;
                                }
                                if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                                    false
                                } else {
                                    panic!("injected stop-predicate panic");
                                }
                            },
                            Duration::from_millis(10),
                            Some(observer.clone()),
                        )
                        .expect("accept cancelable observed")
                    {
                        break stream;
                    }
                };
                armed.store(true, Ordering::SeqCst);
                calls.store(0, Ordering::SeqCst);
                recorded.lock().unwrap().clear();
                let failures_before = pending_observer_failures();
                test_observe::clear();
                let mut buffer = [0u8; 4];
                let outcome = std::panic::catch_unwind(AssertUnwindSafe(|| {
                    let _ = stream.read(&mut buffer);
                }));
                let payload = outcome.expect_err("predicate panic must unwind");
                assert_eq!(
                    payload.downcast_ref::<&str>(),
                    Some(&"injected stop-predicate panic")
                );
                assert_eq!(buffer, [0u8; 4]);
                let expected: Vec<&'static str> = match target {
                    "issued" => vec!["issued"],
                    "confirmed" => vec!["issued", "confirmed"],
                    _ => vec!["issued", "confirmed", "released"],
                };
                assert_eq!(*recorded.lock().unwrap(), expected, "target={target}");
                assert_eq!(
                    pending_observer_failures(),
                    failures_before + 1,
                    "target={target}"
                );
                assert_event_order(&[
                    "cancel_requested",
                    "completion_confirmed",
                    "operation_released",
                ]);
                drop(stream);
                drop(client);
                drop(listener);
                let rebound = IpcListener::bind(&endpoint).expect("rebind same name");
                drop(rebound);
            }
        }
    }

    #[test]
    fn connect_then_disconnect_before_accept_does_not_fail_listener() {
        let endpoint = endpoint("connect-close");
        let listener = IpcListener::bind(&endpoint).expect("bind listener");
        {
            let client = IpcStream::connect(&endpoint).expect("connect client");
            drop(client);
        }
        thread::sleep(Duration::from_millis(20));
        let first = listener
            .accept_cancelable(|| false, Duration::from_millis(10))
            .expect("accept after early client close must not fail");
        drop(first);
        let client_endpoint = endpoint.clone();
        let client =
            thread::spawn(move || IpcStream::connect(&client_endpoint).expect("reconnect client"));
        let mut accepted = None;
        let deadline = Instant::now() + Duration::from_secs(2);
        while accepted.is_none() && Instant::now() < deadline {
            accepted = listener
                .accept_cancelable(|| false, Duration::from_millis(10))
                .expect("accept after disconnect");
        }
        assert!(accepted.is_some(), "listener did not accept next client");
        let _client = client.join().expect("client thread");
        drop(accepted);
        drop(listener);
        let rebound = IpcListener::bind(&endpoint).expect("rebind same name");
        drop(rebound);
    }
}
