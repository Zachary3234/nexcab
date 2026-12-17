//! Pending overlapped operation guard, stop polling, cancellation, and classification.

use std::io;
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_NOT_FOUND, ERROR_OPERATION_ABORTED, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult};
use windows_sys::Win32::System::Threading::WaitForSingleObject;

use super::overlapped::{
    Operation, WaitOutcome, is_disconnect_code, last_os_code, poll_milliseconds,
};
#[cfg(test)]
use super::test_observe;
use crate::ipc::{PendingEvent, PendingObserver, PendingOperationKind, fatal_ipc_error};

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

pub(super) struct PendingSpec {
    pub(super) kind: PendingOperationKind,
    pub(super) requested: u32,
    pub(super) observer: Option<PendingObserver>,
}

pub(super) struct PendingOperation {
    id: u64,
    kind: PendingOperationKind,
    handle: HANDLE,
    operation: Option<Operation>,
    completed: bool,
    observer: Option<PendingObserver>,
    observer_failed: bool,
}

impl PendingOperation {
    pub(super) fn new(handle: HANDLE, operation: Operation, spec: PendingSpec) -> Self {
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

    pub(super) fn cancel_for_stop(&mut self) -> WaitOutcome {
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
pub(super) fn cancel_failure_outcome(cancel_code: u32, final_code: u32) -> WaitOutcome {
    WaitOutcome::Fatal(fatal_ipc_error(format!(
        "CancelIoEx failed during stop: OS error {cancel_code}; final_result={final_code}"
    )))
}

/// Classifies a WaitForSingleObject failure as a fatal IPC error.
pub(super) fn wait_failure_outcome(
    wait_result: u32,
    os_error: u32,
    final_code: u32,
) -> WaitOutcome {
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
pub(super) fn wait_pending(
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

pub(super) fn wait_pending_with_wait(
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
pub(super) fn wait_blocking_operation(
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
