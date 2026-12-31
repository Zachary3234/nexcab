//! Daemon startup sequence, gateway handshake and startup log flushing.

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::Instant;

use nexcab_gateway::{FAILURE_LOG_FLUSH, SignalCheck, StopCause, StopCoordinator};
use nexcab_platform::AdminEndpoint;

use crate::admin::AdminServer;
use crate::gateway::{GATEWAY_STARTUP_TIMEOUT, GatewayService};
use crate::runtime::{DaemonRuntime, STARTUP_PUBLICATION_TIMEOUT, StartupCleanup};

#[cfg(windows)]
use super::EXIT_FAILURE;
use super::serve::{observe_node_failure, serve_loop};
use super::shutdown::{finalize_daemon, finalize_initialization_failure};
use super::signals::{install_shutdown_handlers, shutdown_event_stats, shutdown_requested};
#[cfg(test)]
use crate::app::test_hooks;

fn spawn_gateway(
    listen_addr: std::net::SocketAddr,
    routes: Arc<crate::gateway::RegistryRouteSource>,
    router: Option<Arc<dyn nexcab_gateway::RemoteNodeRouter>>,
    tcp_resolver: Option<Arc<dyn nexcab_gateway::TcpEntryResolver>>,
    gateway_auth: Option<Arc<dyn nexcab_gateway::CredentialValidator>>,
    coordinator: Arc<StopCoordinator>,
    ws_sessions: Arc<nexcab_gateway::WsEntrySessions>,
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
    GatewayService::spawn(
        listen_addr,
        routes,
        router,
        tcp_resolver,
        gateway_auth,
        coordinator,
        ws_sessions,
    )
}

/// Startup stop observation over a pre-fetched node failure flag. Callers
/// that cannot hold a runtime borrow (for example the bounded publication
/// wait, which takes `&mut runtime`) pass the flag they captured earlier.
fn startup_stop_observed_with_flag(
    coordinator: &Arc<StopCoordinator>,
    node_failure: Option<&AtomicBool>,
) -> bool {
    if observe_node_failure(coordinator, node_failure) {
        return true;
    }
    coordinator.observe_signal();
    coordinator.observe_stop(StopCause::StartupFailure)
        || coordinator.has_failure()
        || coordinator.thread_exited()
}

fn startup_stop_observed(
    coordinator: &Arc<StopCoordinator>,
    runtime: Option<&DaemonRuntime>,
) -> bool {
    let node_failure = runtime.and_then(DaemonRuntime::node_failure_flag);
    startup_stop_observed_with_flag(coordinator, node_failure.as_deref())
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
    let message = startup_abort_message(&coordinator, stage, detail);
    finalize_daemon(coordinator, runtime, server, gateway, Some(message))
}

fn startup_abort_message(
    coordinator: &StopCoordinator,
    stage: &str,
    detail: Option<String>,
) -> String {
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
    message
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

// The synchronous admin loop cannot perform its own stop checks while an
// enrollment write waits for SQLite. Observe the same failure sources here.
fn enrollment_write_stop_check(
    coordinator: Arc<StopCoordinator>,
    node_failure: Option<Arc<AtomicBool>>,
) -> SignalCheck {
    Arc::new(move || {
        observe_node_failure(&coordinator, node_failure.as_deref())
            || coordinator.observe_stop(StopCause::GatewayFailed)
    })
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
    let mut cleanup = StartupCleanup::default();
    let mut runtime = match DaemonRuntime::initialize_process(
        home.as_deref(),
        Arc::clone(&coordinator),
        &mut cleanup,
    ) {
        Ok(runtime) => runtime,
        Err(error) => {
            let error = error.to_string();
            let message = if startup_stop_observed(&coordinator, cleanup.runtime.as_ref()) {
                startup_abort_message(&coordinator, "initialize", Some(error))
            } else {
                error
            };
            return finalize_initialization_failure(coordinator, cleanup, message);
        }
    };
    runtime
        .nodes()
        .attach_unlink_stop_check(enrollment_write_stop_check(
            Arc::clone(&coordinator),
            runtime.node_failure_flag(),
        ));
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
                    .with_tcp_mappings(runtime.tcp_mappings())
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
    // The `/node:<ref>/tcp/` redirect resolver reads the synchronized directories,
    // the mapping command channel and the entry-side gate; it is read-only and
    // never changes routing, listeners or mappings.
    let tcp_resolver: Arc<dyn nexcab_gateway::TcpEntryResolver> =
        Arc::new(crate::gateway::DaemonTcpEntryResolver::new(
            runtime.directory_sync(),
            runtime.tcp(),
            runtime.tcp_mappings(),
            runtime.node_id().to_owned(),
        ));
    // Inbound credential validation shares the gateway entry decision with
    // access control. The trusted-network default (`[gateway_auth]` absent or
    // disabled) attaches no validator and leaves every route unchanged.
    let gateway_auth_config = runtime.config().gateway_auth;
    let gateway_auth: Option<Arc<dyn nexcab_gateway::CredentialValidator>> =
        gateway_auth_config.enabled.then(|| {
            Arc::new(
                crate::services::gateway_auth::GatewayTokenStore::from_config(&gateway_auth_config),
            ) as Arc<dyn nexcab_gateway::CredentialValidator>
        });
    // Local WebSocket sessions are closed by registry commits (remove,
    // disable, privatize, WebSocket policy withdrawal) through the shared
    // session table (frozen contract 裁决 D). Attach the table to the
    // registry before the gateway starts serving so no commit can slip
    // between gateway start and registration.
    let ws_sessions = nexcab_gateway::WsEntrySessions::new();
    runtime
        .services()
        .attach_ws_sessions(Arc::clone(&ws_sessions));
    // 裁决 D (cross-node): the same table closes live cross-node WebSocket
    // sessions on registry commits. Attach it to the invocation coordinator
    // that owns the owner-side WS admission, before the gateway starts
    // serving, so no commit can slip between attachment and registration.
    runtime
        .invoke()
        .attach_ws_sessions(Arc::clone(&ws_sessions));
    let gateway = match spawn_gateway(
        listen_addr,
        runtime.gateway_routes(),
        Some(invoke_router),
        Some(tcp_resolver),
        gateway_auth,
        Arc::clone(&coordinator),
        ws_sessions,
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
    // until this publication persists a higher version. Transient SQLite lock
    // contention is retried within STARTUP_PUBLICATION_TIMEOUT with the
    // coordinator state lock released; a stop observed while waiting cancels
    // startup through the shared cancellation path and an expired deadline
    // fails startup through the shared failure cleanup, in both cases without
    // regressing the persisted publication version. The node failure flag is
    // captured up front so the stop predicate can run while `runtime` is
    // mutably borrowed by the publication call.
    let node_failure = runtime.node_failure_flag();
    let publish_deadline = Instant::now() + STARTUP_PUBLICATION_TIMEOUT;
    let published = runtime.publish_directory_at_startup_until(publish_deadline, || {
        startup_stop_observed_with_flag(&coordinator, node_failure.as_deref())
    });
    match published {
        Ok(Some(_)) => {}
        Ok(None) => {
            return startup_abort(
                coordinator,
                Some(runtime),
                Some(server),
                Some(gateway),
                "directory_publish",
                Some("stop observed while waiting for directory publication".to_owned()),
            );
        }
        Err(error) => {
            coordinator.request_stop(StopCause::StartupFailure);
            return finalize_daemon(
                coordinator,
                Some(runtime),
                Some(server),
                Some(gateway),
                Some(error.to_string()),
            );
        }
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

    let server = server.with_gateway(actual_addr);
    serve_loop(&mut runtime, &server, &gateway, &coordinator);
    finalize_daemon(
        coordinator,
        Some(runtime),
        Some(server),
        Some(gateway),
        None,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_retry_observes_node_failure_without_returning_to_the_admin_loop() {
        let coordinator = Arc::new(StopCoordinator::new());
        let failed = Arc::new(AtomicBool::new(false));
        let check =
            enrollment_write_stop_check(Arc::clone(&coordinator), Some(Arc::clone(&failed)));
        assert!(!check());
        failed.store(true, std::sync::atomic::Ordering::Release);
        assert!(check());
        assert_eq!(coordinator.first_cause(), Some(StopCause::NodeFailure));
    }
}
