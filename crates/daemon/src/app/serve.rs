//! Admin connection serving loop for the running daemon.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::admin::{AdminServer, ServeError};
use crate::gateway::GatewayService;
use crate::runtime::DaemonRuntime;
#[cfg(unix)]
use crate::shutdown_stream::ShutdownAwareStream;
use nexcab_gateway::{StopCause, StopCoordinator};
use nexcab_platform::IpcError;

use super::signals::SHUTDOWN_POLL_INTERVAL;
#[cfg(test)]
use crate::app::test_hooks;

pub(super) fn observe_node_failure(
    coordinator: &StopCoordinator,
    failure: Option<&AtomicBool>,
) -> bool {
    if failure.is_some_and(|failure| failure.load(Ordering::Acquire)) {
        coordinator.request_stop(StopCause::NodeFailure);
        true
    } else {
        false
    }
}

pub(super) fn serve_loop(
    runtime: &mut DaemonRuntime,
    server: &AdminServer,
    gateway: &GatewayService,
    coordinator: &Arc<StopCoordinator>,
) {
    let node_failure = runtime.node_failure_flag();
    loop {
        if observe_node_failure(coordinator, node_failure.as_deref())
            || coordinator.observe_stop(StopCause::GatewayFailed)
            || coordinator.thread_exited()
            || gateway.is_finished()
        {
            return;
        }
        match accept_and_serve(server, coordinator, gateway, node_failure.as_deref()) {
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
                if error.is_fatal_ipc() {
                    coordinator.request_stop(StopCause::AdminFailure);
                    let message = format!("admin IPC failure: {error}");
                    let _ = runtime.log_warn(&message);
                    return;
                }
                if error.is_shutdown_cancelled() {
                    return;
                }
                if observe_node_failure(coordinator, node_failure.as_deref())
                    || coordinator.observe_stop(StopCause::GatewayFailed)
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

/// Waits for one connection with a short poll interval on Unix, then serves it
/// through an interruptible stream wrapper whose predicate checks the shared
/// stop record, signal, failure bits, thread exit and join completion.
#[cfg(unix)]
fn accept_and_serve(
    server: &AdminServer,
    coordinator: &Arc<StopCoordinator>,
    gateway: &GatewayService,
    node_failure: Option<&AtomicBool>,
) -> Result<Option<usize>, ServeError> {
    let Some(stream) = server.accept_timeout(SHUTDOWN_POLL_INTERVAL)? else {
        return Ok(None);
    };
    if observe_node_failure(coordinator, node_failure)
        || coordinator.observe_stop(StopCause::GatewayFailed)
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
        observe_node_failure(&coordinator, node_failure)
            || coordinator.observe_stop(StopCause::GatewayFailed)
            || coordinator.thread_exited()
            || coordinator.has_failure()
            || coordinator.is_stopped()
            || gateway.is_finished()
    };
    let mut stream = ShutdownAwareStream::new(stream, requested, SHUTDOWN_POLL_INTERVAL);
    server.serve_connection(&mut stream).map(Some)
}

/// Waits for one connection with a stop-aware cancelable named pipe server
/// stream on Windows and serves it through the shared protocol handler.
#[cfg(windows)]
fn accept_and_serve(
    server: &AdminServer,
    coordinator: &Arc<StopCoordinator>,
    gateway: &GatewayService,
    node_failure: Option<&AtomicBool>,
) -> Result<Option<usize>, ServeError> {
    #[cfg(test)]
    if test_hooks::fault_enabled("admin_wait_error") {
        return Err(ServeError::Frame(nexcab_protocol::frame::FrameError::Io(
            nexcab_platform::fatal_ipc_error("injected administrator IPC wait failure"),
        )));
    }
    let requested = || {
        observe_node_failure(coordinator, node_failure)
            || coordinator.observe_stop(StopCause::GatewayFailed)
            || coordinator.thread_exited()
            || coordinator.has_failure()
            || coordinator.is_stopped()
            || gateway.is_finished()
    };
    #[cfg(test)]
    let accepted = server.accept_cancelable_observed(
        requested,
        SHUTDOWN_POLL_INTERVAL,
        test_hooks::pending_observer(),
    )?;
    #[cfg(not(test))]
    let accepted = server.accept_cancelable(requested, SHUTDOWN_POLL_INTERVAL)?;
    let Some(mut stream) = accepted else {
        return Ok(None);
    };
    if observe_node_failure(coordinator, node_failure)
        || coordinator.observe_stop(StopCause::GatewayFailed)
        || coordinator.thread_exited()
        || coordinator.has_failure()
        || coordinator.is_stopped()
        || gateway.is_finished()
    {
        return Ok(None);
    }
    server.serve_connection(&mut stream).map(Some)
}
