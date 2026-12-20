//! Daemon startup and shutdown lifecycle.
//!
//! Startup runs one step at a time in a fixed order: resolve the home layout,
//! prepare the private directories, ensure the static config placeholder, open
//! the log, load or create the local identity, and finally open and migrate the
//! SQLite database. Shutdown flushes and closes the log and closes the SQLite
//! connection so file descriptors and locks are released before a restart.

pub(crate) mod atomic_file;
pub mod config;
pub mod identity;
pub mod logging;

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexcab_platform::paths::{HomeError, HomeLayout};
use nexcab_protocol::admin::DaemonStatus;

use crate::atomic_file::write_new_file;
use crate::config::{ConfigError, DAEMON_CONFIG_TEMPLATE, DaemonConfig, load_config};
use crate::directory_store::{DirectoryStore, StoreError};
use crate::directory_sync::DirectorySyncCoordinator;
use crate::enrollment::{EnrollmentError, EnrollmentStore};
use crate::gateway::RegistryRouteSource;
use crate::health::{
    HEALTH_PROBE_INTERVAL_MS, HEALTH_PROBE_TIMEOUT_MS, HealthCoordinator, HealthError,
    HealthProbeService,
};
use crate::identity::{Identity, IdentityError};
use crate::invoke::InvocationCoordinator;
use crate::logging::{LogError, Logger};
use crate::node::{EnrollmentService, NodeError, NodeManager};
use crate::services::{ROUTE_NOTIFICATION_QUEUE_CAPACITY, ServiceError, ServiceRegistry};

/// Initial content of a new static configuration file.
///
/// Fresh installs receive the English-commented `[daemon]` template with an
/// active table header and all six fields commented out at their defaults. It
/// is written only when `config.toml` does not exist and existing files are
/// never overwritten.
pub const INITIAL_CONFIG_CONTENT: &str = DAEMON_CONFIG_TEMPLATE;

/// Bounded wall-clock budget for startup directory publication retries.
///
/// Startup publication retries transient SQLite lock contention (about every
/// 5 ms) for at most this long before the daemon reports a startup failure.
/// Every wait runs with the directory coordinator state lock released, so
/// concurrent readers stay responsive.
pub const STARTUP_PUBLICATION_TIMEOUT: Duration = Duration::from_secs(5);

/// Failures while initializing or shutting down the daemon runtime.
#[derive(Debug)]
pub enum RuntimeError {
    /// Home resolution or private directory preparation failed.
    Home(HomeError),
    /// Identity loading or creation failed.
    Identity(IdentityError),
    /// SQLite open, migration, or shutdown failed.
    Storage(StoreError),
    /// Enrollment storage initialization failed.
    Enrollment(EnrollmentError),
    /// Node manager initialization failed.
    Node(NodeError),
    /// Node enrollment listener failed to start or stop.
    NodeService(String),
    /// Health coordinator initialisation or shutdown failed.
    Health(HealthError),
    /// Active health probe loop failed to start.
    HealthProbe(String),
    /// Directory synchronisation initialisation or publication failed.
    DirectorySync(crate::directory_sync::DirectorySyncError),
    /// Service configuration loading or validation failed.
    Services(ServiceError),
    /// Static config.toml loading or validation failed.
    Config(ConfigError),
    /// Log file open or write failed.
    Log(LogError),
    /// Filesystem operation failed.
    Io(io::Error),
    /// The config path exists but is not a regular file.
    ConfigNotAFile(PathBuf),
    /// The runtime has already shut down.
    Shutdown,
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Home(error) => write!(formatter, "daemon home error: {error}"),
            Self::Identity(error) => write!(formatter, "daemon identity error: {error}"),
            Self::Storage(error) => write!(formatter, "daemon storage error: {error}"),
            Self::Enrollment(error) => write!(formatter, "daemon enrollment error: {error}"),
            Self::Node(error) => write!(formatter, "daemon node error: {error}"),
            Self::NodeService(message) => {
                write!(formatter, "daemon node listener error: {message}")
            }
            Self::Health(error) => write!(formatter, "daemon health error: {error}"),
            Self::HealthProbe(message) => {
                write!(formatter, "daemon health probe error: {message}")
            }
            Self::DirectorySync(error) => {
                write!(formatter, "daemon directory sync error: {error}")
            }
            Self::Services(error) => write!(formatter, "daemon services error: {error}"),
            Self::Config(error) => write!(formatter, "daemon config error: {error}"),
            Self::Log(error) => write!(formatter, "daemon log error: {error}"),
            Self::Io(error) => write!(formatter, "daemon runtime I/O error: {error}"),
            Self::ConfigNotAFile(path) => write!(
                formatter,
                "config path is not a regular file: {}",
                path.display()
            ),
            Self::Shutdown => write!(formatter, "daemon runtime has shut down"),
        }
    }
}

impl std::error::Error for RuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Home(error) => Some(error),
            Self::Identity(error) => Some(error),
            Self::Storage(error) => Some(error),
            Self::Enrollment(error) => Some(error),
            Self::Node(error) => Some(error),
            Self::Health(error) => Some(error),
            Self::DirectorySync(error) => Some(error),
            Self::NodeService(_) | Self::HealthProbe(_) => None,
            Self::Services(error) => Some(error),
            Self::Config(error) => Some(error),
            Self::Log(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::ConfigNotAFile(_) | Self::Shutdown => None,
        }
    }
}

impl From<io::Error> for RuntimeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<HomeError> for RuntimeError {
    fn from(error: HomeError) -> Self {
        Self::Home(error)
    }
}

impl From<IdentityError> for RuntimeError {
    fn from(error: IdentityError) -> Self {
        Self::Identity(error)
    }
}

impl From<StoreError> for RuntimeError {
    fn from(error: StoreError) -> Self {
        Self::Storage(error)
    }
}

impl From<EnrollmentError> for RuntimeError {
    fn from(error: EnrollmentError) -> Self {
        Self::Enrollment(error)
    }
}

impl From<NodeError> for RuntimeError {
    fn from(error: NodeError) -> Self {
        Self::Node(error)
    }
}

impl From<ServiceError> for RuntimeError {
    fn from(error: ServiceError) -> Self {
        Self::Services(error)
    }
}

impl From<ConfigError> for RuntimeError {
    fn from(error: ConfigError) -> Self {
        Self::Config(error)
    }
}

impl From<HealthError> for RuntimeError {
    fn from(error: HealthError) -> Self {
        Self::Health(error)
    }
}

impl From<crate::directory_sync::DirectorySyncError> for RuntimeError {
    fn from(error: crate::directory_sync::DirectorySyncError) -> Self {
        Self::DirectorySync(error)
    }
}

impl From<LogError> for RuntimeError {
    fn from(error: LogError) -> Self {
        Self::Log(error)
    }
}

/// Diagnostics from stopping the runtime's component threads before release.
#[derive(Debug, Default)]
pub struct RuntimeStopReport {
    /// Component join error messages (node listener and/or health probe).
    pub errors: Vec<String>,
    /// Whether the health probe thread stop failed (timeout or panic).
    pub health_probe_failed: bool,
    /// Component threads that were not joined before the shared deadline.
    pub unjoined_threads: Vec<&'static str>,
}

/// Storage, coordinator and log resources handed to the bounded close worker.
///
/// Taking these out of [`DaemonRuntime`] lets the process stop path close them
/// on a dedicated thread within the shared T0 deadline instead of blocking the
/// final release synchronously.
pub struct RuntimeClosables {
    health: Arc<HealthCoordinator>,
    nodes: Arc<NodeManager>,
    directory_sync: Arc<DirectorySyncCoordinator>,
    store: Option<DirectoryStore>,
    logger: Option<Logger>,
}

impl RuntimeClosables {
    /// Closes the health/directory coordinators, SQLite stores and log file.
    ///
    /// All close attempts are made even when an earlier one fails; the first
    /// error is returned. Under test fault injection a slow close can be
    /// modelled at the entry of this function; the process stop path waits for
    /// this work only within the shared T0 budget and reports it unjoined when
    /// the budget expires instead of claiming it closed.
    pub fn close_storage_and_log(mut self) -> Result<(), RuntimeError> {
        #[cfg(test)]
        crate::app::test_hooks::inject_delay("storage_close_delay");
        let health_close = self.health.close().map_err(RuntimeError::Health);
        let node_store_close = self.nodes.close_store().map_err(RuntimeError::Enrollment);
        let directory_sync_close = self
            .directory_sync
            .close()
            .map_err(RuntimeError::DirectorySync);

        let log_note = match self.logger.as_mut() {
            Some(logger) => logger
                .info("shutdown: closing storage and log")
                .and_then(|()| logger.flush())
                .map_err(RuntimeError::Log),
            None => Ok(()),
        };

        let store_close = match self.store.take() {
            Some(store) => store.close().map_err(RuntimeError::Storage),
            None => Ok(()),
        };
        let logger_close = match self.logger.take() {
            Some(logger) => logger.close().map_err(RuntimeError::Log),
            None => Ok(()),
        };

        health_close?;
        node_store_close?;
        directory_sync_close?;
        log_note?;
        store_close?;
        logger_close?;
        Ok(())
    }
}

/// Debug view of the bounded mapping management handle.
///
/// [`crate::tcp::management::TcpMappingHandle`] only derives `Clone` (its
/// channel sender has no `Debug` implementation), so the runtime stores this
/// wrapper to keep [`DaemonRuntime`]'s `Debug` derivation intact.
struct DebugTcpMappingHandle(crate::tcp::management::TcpMappingHandle);

impl fmt::Debug for DebugTcpMappingHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TcpMappingHandle")
            .finish_non_exhaustive()
    }
}

/// Initialized daemon runtime state: home layout, identity, and migrated storage.
#[derive(Debug)]
pub struct DaemonRuntime {
    home: HomeLayout,
    identity: Identity,
    store: Option<DirectoryStore>,
    logger: Option<Logger>,
    schema_version: u32,
    config: DaemonConfig,
    services: Arc<ServiceRegistry>,
    gateway_routes: Arc<RegistryRouteSource>,
    nodes: Arc<NodeManager>,
    directory_sync: Arc<DirectorySyncCoordinator>,
    health: Arc<HealthCoordinator>,
    invoke: Arc<InvocationCoordinator>,
    tcp: Arc<crate::tcp::forward::TcpCoordinator>,
    tcp_mappings: DebugTcpMappingHandle,
    health_probe: Option<HealthProbeService>,
    node_service: Option<EnrollmentService>,
}

impl DaemonRuntime {
    /// Resolves the home directory (explicit path, `NEXCAB_HOME`, or platform
    /// default) and initializes the runtime there.
    pub fn initialize(explicit_home: Option<&Path>) -> Result<Self, RuntimeError> {
        let home = HomeLayout::resolve(explicit_home)?;
        Self::initialize_in(home)
    }

    /// Initializes the runtime inside an already resolved home layout.
    ///
    /// Steps run serially: layout, config, log, identity, storage.
    pub fn initialize_in(home: HomeLayout) -> Result<Self, RuntimeError> {
        home.prepare()?;
        ensure_config_file(&home.config_path())?;
        let config = load_config(&home.config_path())?;

        let mut logger = Logger::open(&home.log_path())?;
        logger.info(&format!("startup: home {}", home.root().display()))?;
        logger.info(&format!("daemon name: {}", config.name))?;
        if let Some(hint) = config.migration_hint() {
            logger.warn(hint)?;
        }
        if let Some(warning) = config.gateway_exposure_warning() {
            logger.warn(&warning)?;
        }

        let identity = Identity::load_or_create(&home.identity_dir())?;
        logger.info(&format!(
            "identity {}: node_id={}",
            if identity.created() {
                "created"
            } else {
                "loaded"
            },
            identity.node_id()
        ))?;

        let store = DirectoryStore::open(&home.database_path())?;
        let schema_version = store.schema_version();
        logger.info(&format!("storage ready: schema_version={schema_version}"))?;
        let enrollment_store = Arc::new(std::sync::Mutex::new(EnrollmentStore::open(
            &home.database_path(),
        )?));
        let nodes = Arc::new(
            NodeManager::new(enrollment_store, &identity)?
                .with_configured_peers(config.node_peers.clone()),
        );

        let (services, route_changes) =
            ServiceRegistry::open(home.services_dir(), ROUTE_NOTIFICATION_QUEUE_CAPACITY)?;
        let snapshot = services.current_snapshot();
        logger.info(&format!(
            "services ready: groups={} snapshot_version={}",
            snapshot.groups().len(),
            snapshot.version()
        ))?;
        // The owner directory coordinator starts unavailable; startup
        // publication happens after all startup bind steps succeed and always
        // persists a strictly higher version before remote requests are served.
        let directory_sync = Arc::new(DirectorySyncCoordinator::open(
            &home.database_path(),
            identity.node_id(),
        )?);
        let health = Arc::new(HealthCoordinator::open(
            &home.database_path(),
            identity.node_id(),
        )?);
        // The bounded startup publication retry reports its first SQLite lock
        // contention through a dedicated log sink; the sink stays absent when
        // the log file cannot be reopened, which never blocks startup.
        if let Ok(sink_logger) = Logger::open(&home.log_path()) {
            let sink_logger = Arc::new(std::sync::Mutex::new(sink_logger));
            directory_sync.set_log_sink(Arc::new(move |line: &str| {
                if let Ok(mut guard) = sink_logger.lock() {
                    let _ = guard.info(line);
                    let _ = guard.flush();
                }
            }));
        }
        if let Ok(sink_logger) = Logger::open(&home.log_path()) {
            let sink_logger = Arc::new(std::sync::Mutex::new(sink_logger));
            health.set_log_sink(Arc::new(move |line: &str| {
                if let Ok(mut guard) = sink_logger.lock() {
                    let _ = guard.info(line);
                    let _ = guard.flush();
                }
            }));
        }
        let services = Arc::new(services);
        let invoke = Arc::new(InvocationCoordinator::new(
            identity.node_id(),
            Arc::clone(&directory_sync),
            Arc::clone(&services),
        ));
        nodes.attach_invoke(Arc::clone(&invoke));
        let tcp = Arc::new(crate::tcp::forward::TcpCoordinator::new(
            identity.node_id(),
            Arc::clone(&directory_sync),
            Arc::clone(&services),
        ));
        directory_sync.attach_tcp(&tcp)?;
        nodes.attach_tcp(&tcp)?;
        services.attach_tcp(&tcp);
        // The bounded mapping command channel is created before the node
        // service starts: the receiver side is owned by the mapping worker
        // thread and the sender handle is kept by the runtime for the
        // management server and the gateway redirect resolver. The node
        // service startup handshake only completes after the mapping worker
        // reports ready, so this function returns with the worker serving.
        let (tcp_mappings, mapping_commands) = crate::tcp::management::command_channel();
        let node_service = EnrollmentService::spawn_with_coordinators(
            &config,
            &nodes,
            &identity,
            std::time::Duration::from_secs(5),
            Some(home.log_path()),
            Some(Arc::clone(&directory_sync)),
            Some(Arc::clone(&health)),
            Some(Arc::clone(&invoke)),
            Some((Arc::clone(&tcp), home.database_path(), mapping_commands)),
        )
        .map_err(RuntimeError::NodeService)?;
        let health_probe = HealthProbeService::spawn(
            Arc::clone(&health),
            Arc::clone(&services),
            std::time::Duration::from_millis(HEALTH_PROBE_INTERVAL_MS),
            std::time::Duration::from_millis(HEALTH_PROBE_TIMEOUT_MS),
        )
        .map_err(RuntimeError::HealthProbe)?;
        let listening = node_service
            .local_addrs()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        logger.info(&format!(
            "node enrollment listening: {listening} node_id={}",
            node_service.node_id()
        ))?;
        logger.flush()?;
        let gateway_routes = Arc::new(RegistryRouteSource::new(
            Arc::clone(&services),
            Some(route_changes),
        ));

        Ok(Self {
            home,
            identity,
            store: Some(store),
            logger: Some(logger),
            schema_version,
            config,
            services,
            gateway_routes,
            nodes,
            directory_sync,
            health,
            invoke,
            tcp,
            tcp_mappings: DebugTcpMappingHandle(tcp_mappings),
            health_probe: Some(health_probe),
            node_service: Some(node_service),
        })
    }

    /// Returns the resolved home layout.
    pub fn home(&self) -> &HomeLayout {
        &self.home
    }

    /// Returns the local identity.
    pub fn identity(&self) -> &Identity {
        &self.identity
    }

    /// Returns the local node id.
    pub fn node_id(&self) -> &str {
        self.identity.node_id()
    }

    /// Returns the schema version applied to the database at startup.
    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Returns the validated static configuration.
    pub fn config(&self) -> DaemonConfig {
        self.config.clone()
    }

    /// Returns the configured loopback HTTP gateway listen address.
    pub fn gateway_listen(&self) -> std::net::SocketAddr {
        self.config.gateway_listen
    }

    /// Returns the daemon status snapshot reported by the management protocol.
    ///
    /// The fields are fixed for the lifetime of this runtime: the software
    /// version, the stable local node id, and the applied schema version.
    pub fn status(&self) -> DaemonStatus {
        DaemonStatus {
            software_version: env!("CARGO_PKG_VERSION").to_owned(),
            node_id: self.identity.node_id().to_owned(),
            schema_version: self.schema_version,
        }
    }

    /// Appends an informational record to the daemon log.
    ///
    /// Returns [`RuntimeError::Shutdown`] when the runtime has shut down.
    pub fn log_info(&mut self, message: &str) -> Result<(), RuntimeError> {
        match self.logger.as_mut() {
            Some(logger) => logger.info(message).map_err(RuntimeError::Log),
            None => Err(RuntimeError::Shutdown),
        }
    }

    /// Appends a warning record to the daemon log.
    ///
    /// Returns [`RuntimeError::Shutdown`] when the runtime has shut down.
    pub fn log_warn(&mut self, message: &str) -> Result<(), RuntimeError> {
        match self.logger.as_mut() {
            Some(logger) => logger.warn(message).map_err(RuntimeError::Log),
            None => Err(RuntimeError::Shutdown),
        }
    }

    /// Appends an error record to the daemon log.
    ///
    /// Returns [`RuntimeError::Shutdown`] when the runtime has shut down.
    pub fn log_error(&mut self, message: &str) -> Result<(), RuntimeError> {
        match self.logger.as_mut() {
            Some(logger) => logger.error(message).map_err(RuntimeError::Log),
            None => Err(RuntimeError::Shutdown),
        }
    }

    /// Appends an error record and flushes it immediately.
    pub fn log_error_flush(&mut self, message: &str) -> Result<(), RuntimeError> {
        match self.logger.as_mut() {
            Some(logger) => logger
                .error(message)
                .and_then(|()| logger.flush())
                .map_err(RuntimeError::Log),
            None => Err(RuntimeError::Shutdown),
        }
    }

    /// Appends an informational record and flushes it immediately.
    pub fn log_info_flush(&mut self, message: &str) -> Result<(), RuntimeError> {
        match self.logger.as_mut() {
            Some(logger) => logger
                .info(message)
                .and_then(|()| logger.flush())
                .map_err(RuntimeError::Log),
            None => Err(RuntimeError::Shutdown),
        }
    }

    /// Returns whether the runtime has shut down.
    pub fn is_shutdown(&self) -> bool {
        self.store.is_none()
    }

    /// Returns the open directory store.
    pub fn store(&self) -> Result<&DirectoryStore, RuntimeError> {
        self.store.as_ref().ok_or(RuntimeError::Shutdown)
    }

    /// Returns the open directory store for mutation.
    pub fn store_mut(&mut self) -> Result<&mut DirectoryStore, RuntimeError> {
        self.store.as_mut().ok_or(RuntimeError::Shutdown)
    }

    /// Returns a shared handle to the local service registry.
    ///
    /// The registry publishes immutable route snapshots independently of the
    /// SQLite directory store; callers can keep using published snapshots after
    /// `shutdown()` closes SQLite.
    pub fn services(&self) -> Arc<ServiceRegistry> {
        Arc::clone(&self.services)
    }

    /// Returns the shared node enrollment manager.
    pub fn nodes(&self) -> Arc<NodeManager> {
        Arc::clone(&self.nodes)
    }

    /// Returns the shared directory synchronisation coordinator.
    pub fn directory_sync(&self) -> Arc<DirectorySyncCoordinator> {
        Arc::clone(&self.directory_sync)
    }

    /// Returns the shared display-only health coordinator.
    /// Returns the cross-node invocation coordinator.
    pub fn invoke(&self) -> Arc<InvocationCoordinator> {
        Arc::clone(&self.invoke)
    }

    /// Returns the TCP forwarding coordinator.
    pub fn tcp(&self) -> Arc<crate::tcp::forward::TcpCoordinator> {
        Arc::clone(&self.tcp)
    }

    /// Returns a clone of the bounded TCP mapping management handle.
    ///
    /// The handle is shared by the administration server and the gateway
    /// `/tcp/` redirect resolver. When the node service (which owns the
    /// mapping worker) stops, the command channel closes and every pending
    /// or future command fails immediately.
    pub(crate) fn tcp_mappings(&self) -> crate::tcp::management::TcpMappingHandle {
        self.tcp_mappings.0.clone()
    }

    /// Returns the display-only health coordinator.
    pub fn health(&self) -> Arc<HealthCoordinator> {
        Arc::clone(&self.health)
    }

    /// Republishes the local shared directory from the current service
    /// registry snapshot after a service change or reload.
    pub fn republish_directory(
        &self,
    ) -> Result<crate::directory_sync::PublishOutcome, RuntimeError> {
        let snapshot = self.services.current_snapshot();
        let (outcome, _) = self.directory_sync.republish(&snapshot)?;
        Ok(outcome)
    }

    /// Persists the startup rebuild of the local shared directory.
    ///
    /// Must run after startup bind steps succeed and before the daemon serves
    /// requests. It always allocates a strictly higher version than the
    /// previous persisted publication, fixing the committed-file/unpublished
    /// window. Transient SQLite lock contention is retried within
    /// [`STARTUP_PUBLICATION_TIMEOUT`]; a failure is reported and keeps
    /// remote directory service unavailable without regressing the persisted
    /// version.
    pub fn publish_directory_at_startup(
        &mut self,
    ) -> Result<crate::directory_sync::PublishOutcome, RuntimeError> {
        let deadline = Instant::now() + STARTUP_PUBLICATION_TIMEOUT;
        match self.publish_directory_at_startup_until(deadline, || false)? {
            Some(outcome) => Ok(outcome),
            // The never-stopping predicate above can never cancel the wait.
            None => Err(RuntimeError::Shutdown),
        }
    }

    /// Persists the startup rebuild with a bounded contention retry.
    ///
    /// `deadline` bounds the total wait for SQLite lock contention (retried
    /// about every 5 ms with the coordinator state lock released); `should_stop`
    /// is checked before every attempt and while waiting. Returns:
    ///
    /// - `Ok(Some(outcome))` when exactly one higher version was persisted in
    ///   this call; the `directory published` log is written exactly once.
    /// - `Ok(None)` when the stop predicate was observed while waiting; the
    ///   caller proceeds with its startup cancellation path.
    /// - `Err` when publication fails without contention or the deadline
    ///   expires under contention; the persisted version never regresses and
    ///   remote directory service stays unavailable.
    pub fn publish_directory_at_startup_until<F>(
        &mut self,
        deadline: Instant,
        should_stop: F,
    ) -> Result<Option<crate::directory_sync::PublishOutcome>, RuntimeError>
    where
        F: Fn() -> bool,
    {
        let snapshot = self.services.current_snapshot();
        let published =
            self.directory_sync
                .republish_at_startup_until(&snapshot, deadline, should_stop)?;
        let Some((outcome, _)) = published else {
            return Ok(None);
        };
        let node_id = self.identity.node_id().to_owned();
        self.log_info(&format!(
            "directory published: node_id={node_id} {outcome:?}"
        ))?;
        Ok(Some(outcome))
    }

    /// Returns the configured restricted enrollment node listen address.
    pub fn node_listen(&self) -> std::net::SocketAddr {
        self.config.node_listen
    }

    pub(crate) fn node_failure_flag(&self) -> Option<Arc<std::sync::atomic::AtomicBool>> {
        self.node_service
            .as_ref()
            .map(EnrollmentService::failure_flag)
    }

    /// Returns the actual bound enrollment listener address, if running.
    pub fn node_service_addr(&self) -> Option<std::net::SocketAddr> {
        self.node_service
            .as_ref()
            .map(EnrollmentService::local_addr)
    }

    /// Returns every actual bound enrollment listener address, if running.
    pub fn node_service_addrs(&self) -> Option<Vec<std::net::SocketAddr>> {
        self.node_service
            .as_ref()
            .map(|service| service.local_addrs().to_vec())
    }

    /// Returns the gateway route source connected to the registry and the
    /// bounded route-change hint queue.
    ///
    /// The source follows the consumer contract (first read and overflow
    /// recovery via `sync_latest`) and falls back to the registry's published
    /// snapshot when hints are lost or the receiver is unavailable.
    pub fn gateway_routes(&self) -> Arc<RegistryRouteSource> {
        Arc::clone(&self.gateway_routes)
    }

    /// Delivers stop signals to the runtime component threads without waiting.
    ///
    /// Called at the shared stop origin T0 so the node listener/peer workers
    /// and the health probe loop stop concurrently with gateway draining.
    pub fn request_component_stop(&self) {
        if let Some(service) = self.node_service.as_ref() {
            service.request_stop();
        }
        if let Some(probe) = self.health_probe.as_ref() {
            probe.request_stop();
        }
    }

    /// Stops component threads, waiting for each until `deadline`.
    ///
    /// Both waits share the absolute deadline (T0-based shared budget), so a
    /// slow probe thread cannot add its own budget after a gateway drain. On
    /// timeout the join handle is dropped, the unjoined thread is recorded in
    /// the report and cleanup continues.
    pub fn stop_components_before(&mut self, deadline: Instant) -> RuntimeStopReport {
        let mut report = RuntimeStopReport::default();
        self.request_component_stop();
        if let Some(service) = self.node_service.take() {
            let (result, unjoined) = service.join_before(deadline);
            if unjoined {
                report.unjoined_threads.push("node-listener");
            }
            if let Err(error) = result {
                report
                    .errors
                    .push(format!("daemon node listener error: {error}"));
            }
        }
        if let Some(mut probe) = self.health_probe.take() {
            let (result, unjoined) = probe.stop_and_join_before(deadline);
            if unjoined {
                report.unjoined_threads.push("health-probe");
            }
            if let Err(error) = result {
                report.health_probe_failed = true;
                report
                    .errors
                    .push(format!("daemon health probe error: {error}"));
            }
        }
        report
    }

    /// Moves the storage/coordinator/log resources into [`RuntimeClosables`],
    /// leaving the runtime without an owned store or logger.
    ///
    /// The probe and node component threads must be stopped (or reported
    /// unjoined) before the closables are closed.
    pub fn take_closables(&mut self) -> RuntimeClosables {
        RuntimeClosables {
            health: Arc::clone(&self.health),
            nodes: Arc::clone(&self.nodes),
            directory_sync: Arc::clone(&self.directory_sync),
            store: self.store.take(),
            logger: self.logger.take(),
        }
    }

    /// Flushes and closes the log and closes the SQLite connection.
    ///
    /// Calling shutdown again after it completed is a no-op. Dropping the
    /// runtime performs the same best-effort cleanup when shutdown was not
    /// called explicitly. This convenience path uses the probe's local stop
    /// budget and an unbounded node join; the process stop path uses
    /// [`DaemonRuntime::stop_components_before`] with the shared T0 deadline.
    pub fn shutdown(&mut self) -> Result<(), RuntimeError> {
        if self.store.is_none()
            && self.logger.is_none()
            && self.node_service.is_none()
            && self.health_probe.is_none()
        {
            return Ok(());
        }
        self.request_component_stop();
        let mut first_error: Option<RuntimeError> = None;
        if let Some(service) = self.node_service.take()
            && let Err(error) = service.stop_and_join()
        {
            first_error = Some(RuntimeError::NodeService(error));
        }
        if let Some(mut probe) = self.health_probe.take()
            && let Err(error) = probe.stop_and_join()
            && first_error.is_none()
        {
            first_error = Some(RuntimeError::HealthProbe(error));
        }
        let close_result = self.take_closables().close_storage_and_log();
        match first_error {
            Some(error) => Err(error),
            None => close_result,
        }
    }
}

impl Drop for DaemonRuntime {
    fn drop(&mut self) {
        let _ = self.shutdown();
    }
}

fn ensure_config_file(path: &Path) -> Result<(), RuntimeError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_file() => {
            return Err(RuntimeError::ConfigNotAFile(path.to_path_buf()));
        }
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(RuntimeError::Io(error)),
    }
    write_new_file::<RuntimeError>(path, 0o600, |file| {
        std::io::Write::write_all(file, INITIAL_CONFIG_CONTENT.as_bytes())?;
        Ok(())
    })?;
    Ok(())
}
