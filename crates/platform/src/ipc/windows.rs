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

mod cancellation;
mod handle;
mod listener;
mod overlapped;
mod security;
mod stream;

pub use cancellation::pending_observer_failures;
pub use listener::IpcListener;
pub use stream::{CancelableServerStream, IpcStream};

#[cfg(test)]
use super::PendingOperationKind;
#[cfg(test)]
use cancellation::{
    PendingOperation, PendingSpec, cancel_failure_outcome, wait_failure_outcome,
    wait_pending_with_wait,
};
#[cfg(test)]
use handle::OwnedHandle;
#[cfg(test)]
use listener::{create_pipe_instance, wide_pipe_name};
#[cfg(test)]
use overlapped::{Operation, WaitOutcome, last_os_code};
#[cfg(test)]
use stream::{blocking_overlapped_io_with_wait, connect_blocking, connect_blocking_with_wait};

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
