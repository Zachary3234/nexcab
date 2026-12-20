//! Daemon startup sequence, gateway handshake and startup log flushing.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use nexcab_gateway::{FAILURE_LOG_FLUSH, SignalCheck, StopCause, StopCoordinator};
use nexcab_platform::AdminEndpoint;

use crate::admin::AdminServer;
use crate::gateway::{GATEWAY_STARTUP_TIMEOUT, GatewayService};
use crate::runtime::DaemonRuntime;

#[cfg(windows)]
use super::EXIT_FAILURE;
use super::serve::{observe_node_failure, serve_loop};
use super::shutdown::finalize_daemon;
use super::signals::{install_shutdown_handlers, shutdown_event_stats, shutdown_requested};
#[cfg(test)]
use crate::app::test_hooks;

fn spawn_gateway(
    listen_addr: std::net::SocketAddr,
    routes: Arc<crate::gateway::RegistryRouteSource>,
    router: Option<Arc<dyn nexcab_gateway::RemoteNodeRouter>>,
    coordinator: Arc<StopCoordinator>,
) -> Result<GatewayService, String> {
    #[cfg(test)]
    if let Some(trigger) = test_hooks::trigger_path() {
        return GatewayService::spawn_test_panic_with_trigger(
            listen_addr,
            routes,
            router,
            coordinator,
            trigger,
        );
    }
    GatewayService::spawn(listen_addr, routes, router, coordinator)
}

fn startup_stop_observed(
    coordinator: &Arc<StopCoordinator>,
    runtime: Option<&DaemonRuntime>,
) -> bool {
    let node_failure = runtime.and_then(DaemonRuntime::node_failure_flag);
    if observe_node_failure(coordinator, node_failure.as_deref()) {
        return true;
    }
    coordinator.observe_signal();
    coordinator.observe_stop(StopCause::StartupFailure)
        || coordinator.has_failure()
        || coordinator.thread_exited()
}

/// Startup cancellation before the final readiness check: cleanup and exit
/// nonzero while preserving any concurrent failure bits and the first cause.
fn startup_abort(
    coordinator: Arc<StopCoordinator>,
    runtime: Option<DaemonRuntime>,
    server: Option<AdminServer>,
    gateway: Option<GatewayService>,
    stage: &str,
    detail: Option<String>,
) -> ExitCode {
    coordinator.observe_signal();
    if !coordinator.is_stopped() {
        coordinator.request_stop(StopCause::StartupFailure);
    }
    coordinator.mark_failure_cause(StopCause::StartupFailure);
    let mut message = format!(
        "startup cancelled at stage={stage} first_cause={} failures={}",
        coordinator
            .first_cause()
            .map(StopCause::as_str)
            .unwrap_or("none"),
        coordinator.failure_names()
    );
    let stats = shutdown_event_stats();
    if !stats.is_empty() {
        message.push(' ');
        message.push_str(&stats);
    }
    if let Some(detail) = detail {
        message.push_str(&format!(": {detail}"));
    }
    finalize_daemon(coordinator, runtime, server, gateway, Some(message))
}

fn flush_startup_log(
    runtime: &mut DaemonRuntime,
    message: &str,
    error_prefix: &str,
    fault_name: &str,
) -> Result<(), String> {
    #[cfg(test)]
    if test_hooks::fault_enabled(fault_name) {
        return Err(format!("{error_prefix}: injected log flush failure"));
    }
    let _ = fault_name;
    runtime
        .log_info_flush(message)
        .map_err(|error| format!("{error_prefix}: {error}"))
}

pub fn run_daemon(home: Option<PathBuf>) -> ExitCode {
    #[cfg(unix)]
    install_shutdown_handlers();
    #[cfg(windows)]
    if let Err(error) = install_shutdown_handlers() {
        eprintln!("nexcabd: {error}");
        return ExitCode::from(EXIT_FAILURE);
    }
    let signal_check: SignalCheck = Arc::new(shutdown_requested);
    let coordinator = Arc::new(StopCoordinator::with_signal(signal_check));

    #[cfg(test)]
    test_hooks::barrier("registered");
    if startup_stop_observed(&coordinator, None) {
        return startup_abort(coordinator, None, None, None, "registered", None);
    }

    #[cfg(test)]
    test_hooks::barrier("initialize");
    let mut runtime = match DaemonRuntime::initialize(home.as_deref()) {
        Ok(runtime) => runtime,
        Err(error) => {
            return finalize_daemon(coordinator, None, None, None, Some(error.to_string()));
        }
    };
    if startup_stop_observed(&coordinator, Some(&runtime)) {
        return startup_abort(coordinator, Some(runtime), None, None, "initialize", None);
    }
    let endpoint = match AdminEndpoint::default_for_user() {
        Ok(endpoint) => endpoint,
        Err(error) => {
            return finalize_daemon(
                coordinator,
                Some(runtime),
                None,
                None,
                Some(error.to_string()),
            );
        }
    };
    if startup_stop_observed(&coordinator, Some(&runtime)) {
        return startup_abort(coordinator, Some(runtime), None, None, "before_bind", None);
    }
    let bind_result =
        AdminServer::bind_with_services(&endpoint, runtime.status(), runtime.services()).map(
            |server| {
                server
                    .with_nodes(runtime.nodes())
                    .with_directory_sync(runtime.directory_sync())
                    .with_health(runtime.health())
            },
        );
    let server = match bind_result {
        Ok(server) => server,
        Err(error) => {
            return finalize_daemon(
                coordinator,
                Some(runtime),
                None,
                None,
                Some(error.to_string()),
            );
        }
    };
    #[cfg(test)]
    test_hooks::barrier("bound");
    if startup_stop_observed(&coordinator, Some(&runtime)) {
        return startup_abort(
            coordinator,
            Some(runtime),
            Some(server),
            None,
            "bound",
            None,
        );
    }
    let listen_addr = runtime.gateway_listen();
    if startup_stop_observed(&coordinator, Some(&runtime)) {
        return startup_abort(
            coordinator,
            Some(runtime),
            Some(server),
            None,
            "before_spawn",
            None,
        );
    }
    let invoke_router: Arc<dyn nexcab_gateway::RemoteNodeRouter> = runtime.invoke();
    let gateway = match spawn_gateway(
        listen_addr,
        runtime.gateway_routes(),
        Some(invoke_router),
        Arc::clone(&coordinator),
    ) {
        Ok(gateway) => gateway,
        Err(error) => {
            coordinator.request_stop(StopCause::StartupFailure);
            return finalize_daemon(coordinator, Some(runtime), Some(server), None, Some(error));
        }
    };
    if startup_stop_observed(&coordinator, Some(&runtime)) || gateway.is_finished() {
        return startup_abort(
            coordinator,
            Some(runtime),
            Some(server),
            Some(gateway),
            "spawn",
            None,
        );
    }
    #[cfg(test)]
    test_hooks::barrier("ready_wait");
    if startup_stop_observed(&coordinator, Some(&runtime)) || gateway.is_finished() {
        return startup_abort(
            coordinator,
            Some(runtime),
            Some(server),
            Some(gateway),
            "ready_wait",
            None,
        );
    }
    let actual_addr = match gateway.wait_ready(GATEWAY_STARTUP_TIMEOUT) {
        Ok(address) => address,
        Err(error) => {
            if startup_stop_observed(&coordinator, Some(&runtime)) || gateway.is_finished() {
                return startup_abort(
                    coordinator,
                    Some(runtime),
                    Some(server),
                    Some(gateway),
                    "ready_wait",
                    Some(error),
                );
            }
            coordinator.request_stop(StopCause::StartupFailure);
            return finalize_daemon(
                coordinator,
                Some(runtime),
                Some(server),
                Some(gateway),
                Some(error),
            );
        }
    };
    // Never accept a late ready success after stop was already observed.
    if startup_stop_observed(&coordinator, Some(&runtime)) || gateway.is_finished() {
        return startup_abort(
            coordinator,
            Some(runtime),
            Some(server),
            Some(gateway),
            "ready",
            Some("gateway stopped before startup completed".to_owned()),
        );
    }
    // Startup directory publication runs only after all startup binds succeed:
    // failed startup paths leave existing database files untouched, and peers
    // cannot pull an old publication because the coordinator is unavailable
    // until this publication persists a higher version.
    if let Err(error) = runtime.publish_directory_at_startup() {
        coordinator.request_stop(StopCause::StartupFailure);
        return finalize_daemon(
            coordinator,
            Some(runtime),
            Some(server),
            Some(gateway),
            Some(error.to_string()),
        );
    }
    if startup_stop_observed(&coordinator, Some(&runtime)) {
        return startup_abort(
            coordinator,
            Some(runtime),
            Some(server),
            Some(gateway),
            "directory_published",
            None,
        );
    }
    let pid = std::process::id();
    if startup_stop_observed(&coordinator, Some(&runtime)) {
        return startup_abort(
            coordinator,
            Some(runtime),
            Some(server),
            Some(gateway),
            "before_first_flush",
            None,
        );
    }
    let gateway_line = format!("gateway listening: http://{actual_addr} pid={pid}");
    if let Err(error) = flush_startup_log(
        &mut runtime,
        &gateway_line,
        "failed to flush gateway startup log",
        "first_log_flush",
    ) {
        coordinator.mark_failure(FAILURE_LOG_FLUSH);
        coordinator.request_stop(StopCause::StartupFailure);
        return finalize_daemon(
            coordinator,
            Some(runtime),
            Some(server),
            Some(gateway),
            Some(error),
        );
    }
    if startup_stop_observed(&coordinator, Some(&runtime)) || gateway.is_finished() {
        return startup_abort(
            coordinator,
            Some(runtime),
            Some(server),
            Some(gateway),
            "after_first_flush",
            None,
        );
    }
    #[cfg(test)]
    test_hooks::barrier("between_flushes");
    if startup_stop_observed(&coordinator, Some(&runtime)) || gateway.is_finished() {
        return startup_abort(
            coordinator,
            Some(runtime),
            Some(server),
            Some(gateway),
            "between_flushes",
            None,
        );
    }
    let admin_line = format!("admin endpoint listening: {endpoint}");
    if let Err(error) = flush_startup_log(
        &mut runtime,
        &admin_line,
        "failed to flush admin startup log",
        "second_log_flush",
    ) {
        coordinator.mark_failure(FAILURE_LOG_FLUSH);
        coordinator.request_stop(StopCause::StartupFailure);
        return finalize_daemon(
            coordinator,
            Some(runtime),
            Some(server),
            Some(gateway),
            Some(error),
        );
    }
    if startup_stop_observed(&coordinator, Some(&runtime)) || gateway.is_finished() {
        return startup_abort(
            coordinator,
            Some(runtime),
            Some(server),
            Some(gateway),
            "after_second_flush",
            None,
        );
    }
    // This final stop check is the readiness boundary. A stop observed here
    // still cancels startup and exits nonzero; single listening logs are not
    // proof of readiness.
    if startup_stop_observed(&coordinator, Some(&runtime)) || gateway.is_finished() {
        return startup_abort(
            coordinator,
            Some(runtime),
            Some(server),
            Some(gateway),
            "final_check",
            None,
        );
    }

    serve_loop(&mut runtime, &server, &gateway, &coordinator);
    finalize_daemon(
        coordinator,
        Some(runtime),
        Some(server),
        Some(gateway),
        None,
    )
}
