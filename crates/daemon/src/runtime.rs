//! Daemon startup and shutdown lifecycle.
//!
//! Startup follows the frozen order: read-only path safety, minimal private
//! directories and the exclusive instance lock, main/sidecar split, existing
//! database preflight plus identity/ownership and read-only config checks, or
//! the new-database layout/config/identity/staging/hard-link sequence. Visible
//! writes and component connections happen only after all prechecks succeed.

pub(crate) mod atomic;
pub mod config;
pub mod identity;
pub mod logging;

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use nexcab_platform::paths::{
    DirectoryPolicy, DirectoryState, HomeError, HomeLayout, InstanceLock, LockError,
    inspect_directory,
};
use nexcab_protocol::admin::DaemonStatus;

use crate::atomic::write_new_file;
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
use crate::services::{
    ROUTE_NOTIFICATION_QUEUE_CAPACITY, ServiceError, ServiceLayout, ServiceRegistry,
};
use crate::storage::scheduler::{Database, Role, Scheduler};
use crate::storage::{self, DatabasePreflight, DatabaseRegistration, StorageError, TargetState};

/// Initial content of a new static configuration file.
pub const INITIAL_CONFIG_CONTENT: &str = DAEMON_CONFIG_TEMPLATE;

/// Bounded wall-clock budget for startup directory publication retries.
pub const STARTUP_PUBLICATION_TIMEOUT: Duration = Duration::from_secs(5);

/// Blocks startup during cutover, even if both files exist but are mismatched.
pub const UPGRADE_INCOMPLETE_MARKER: &str = ".nexcab-upgrade-incomplete";

/// Failures while initializing or shutting down the daemon runtime.
#[derive(Debug)]
pub enum RuntimeError {
    /// Home resolution, path safety, or private directory preparation failed.
    Home(HomeError),
    /// Instance lock acquisition failed.
    Lock(LockError),
    /// Identity loading or creation failed.
    Identity(IdentityError),
    /// SQLite preflight, open, migration, or shutdown failed.
    Storage(StoreError),
    /// Creating a new database failed; a residual temporary file may remain.
    CreateDatabase {
        /// Underlying storage creation failure.
        error: StoreError,
        /// Residual temporary file that could not be removed.
        residual_temp: Option<PathBuf>,
    },
    /// Startup failed and a residual temporary file could not be removed.
    ResidualTemp {
        /// Residual temporary file path.
        path: PathBuf,
        /// Underlying startup failure.
        source: Box<RuntimeError>,
    },
    /// Persisted `local_identity` does not match the current identity.
    OwnershipMismatch {
        /// Node id stored in `local_identity`.
        stored: String,
        /// Current identity node id.
        current: String,
    },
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
    /// Cutover has not published a consistent program, database and config.
    UpgradeIncomplete {
        /// Persistent guard marker path.
        marker: PathBuf,
    },
    /// The runtime has already shut down.
    Shutdown,
}

impl fmt::Display for RuntimeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Home(error) => write!(formatter, "daemon home error: {error}"),
            Self::Lock(error) => write!(formatter, "daemon instance lock error: {error}"),
            Self::Identity(error) => write!(formatter, "daemon identity error: {error}"),
            Self::Storage(error) => write!(formatter, "daemon storage error: {error}"),
            Self::CreateDatabase {
                error,
                residual_temp,
            } => {
                write!(formatter, "daemon database creation failed: {error}")?;
                if let Some(path) = residual_temp {
                    write!(
                        formatter,
                        "; residual temporary file could not be removed: {}",
                        path.display()
                    )?;
                }
                Ok(())
            }
            Self::ResidualTemp { path, source } => write!(
                formatter,
                "{source}; residual temporary file could not be removed: {}",
                path.display()
            ),
            Self::OwnershipMismatch { stored, current } => write!(
                formatter,
                "database local_identity node_id does not match current identity (stored {stored}, current {current}); refusing to start without overwriting"
            ),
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
            Self::UpgradeIncomplete { marker } => write!(
                formatter,
                "an upgrade or switch is incomplete (guard marker {}); refusing to start and refusing to initialize a new empty database or default config; follow the manual recovery path",
                marker.display()
            ),
            Self::Shutdown => write!(formatter, "daemon runtime has shut down"),
        }
    }
}

impl std::error::Error for RuntimeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Home(error) => Some(error),
            Self::Lock(error) => Some(error),
            Self::Identity(error) => Some(error),
            Self::Storage(error) => Some(error),
            Self::CreateDatabase { error, .. } => Some(error),
            Self::ResidualTemp { source, .. } => Some(source.as_ref()),
            Self::OwnershipMismatch { .. } => None,
            Self::Enrollment(error) => Some(error),
            Self::Node(error) => Some(error),
            Self::Health(error) => Some(error),
            Self::DirectorySync(error) => Some(error),
            Self::NodeService(_) | Self::HealthProbe(_) => None,
            Self::Services(error) => Some(error),
            Self::Config(error) => Some(error),
            Self::Log(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::ConfigNotAFile(_) | Self::UpgradeIncomplete { .. } | Self::Shutdown => None,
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

impl From<LockError> for RuntimeError {
    fn from(error: LockError) -> Self {
        Self::Lock(error)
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

impl From<StorageError> for RuntimeError {
    fn from(error: StorageError) -> Self {
        Self::Storage(StoreError::Storage(error))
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

/// Polls for thread completion and checks again when the wait expires.
pub(crate) fn wait_for_thread(deadline: Instant, is_finished: impl FnMut() -> bool) -> bool {
    poll_thread_completion(deadline, is_finished, Instant::now, std::thread::sleep)
}

fn poll_thread_completion(
    deadline: Instant,
    mut is_finished: impl FnMut() -> bool,
    mut now: impl FnMut() -> Instant,
    mut sleep: impl FnMut(Duration),
) -> bool {
    while !is_finished() {
        let remaining = deadline.saturating_duration_since(now());
        if remaining.is_zero() {
            return is_finished();
        }
        sleep(remaining.min(Duration::from_millis(1)));
    }
    true
}

/// Diagnostics from stopping the runtime's component threads before release.
#[derive(Debug, Default)]
pub struct RuntimeStopReport {
    /// Component join error messages (node listener and/or health probe).
    pub errors: Vec<String>,
    /// Whether the health probe thread stop failed (timeout or panic).
    pub health_probe_failed: bool,
    /// Component threads that were still running when the wait ended.
    pub unjoined_threads: Vec<&'static str>,
}

/// Storage, coordinator and log resources handed to the bounded close worker.
pub struct RuntimeClosables {
    // A late worker must keep the instance lock through the last log sync.
    _files: Option<Arc<RuntimeFiles>>,
    scheduler: Arc<Scheduler>,
    health: Arc<HealthCoordinator>,
    nodes: Arc<NodeManager>,
    directory_sync: Arc<DirectorySyncCoordinator>,
    store: Option<DirectoryStore>,
    logger: Option<Logger>,
}

impl RuntimeClosables {
    /// Closes the health/directory coordinators, SQLite stores and log file.
    pub fn close_storage_and_log(self) -> Result<(), RuntimeError> {
        #[cfg(test)]
        crate::app::test_hooks::inject_delay("storage_close_delay");
        let health_close = self.health.close().map_err(RuntimeError::Health);
        let node_store_close = self.nodes.close_store().map_err(RuntimeError::Enrollment);
        let directory_sync_close = self
            .directory_sync
            .close()
            .map_err(RuntimeError::DirectorySync);

        let close = close_storage_and_log(&self.scheduler, self.logger, self.store);
        health_close?;
        node_store_close?;
        directory_sync_close?;
        close
    }
}

fn close_storage_and_log(
    scheduler: &Scheduler,
    mut logger: Option<Logger>,
    store: Option<DirectoryStore>,
) -> Result<(), RuntimeError> {
    let close = scheduler.finish().map_err(RuntimeError::from);
    let log_note = match logger.as_mut() {
        Some(logger) => logger
            .info("shutdown: closing storage and log")
            .and_then(|()| match close.as_ref() {
                Ok(summary) => logger.info(summary),
                Err(_) => logger.warn("sqlite: connection close incomplete"),
            })
            .and_then(|()| logger.flush())
            .map_err(RuntimeError::Log),
        None => Ok(()),
    };
    let store_close = match store {
        Some(store) => store.close().map_err(RuntimeError::Storage),
        None => Ok(()),
    };
    let logger_close = match logger {
        Some(logger) => logger.close().map_err(RuntimeError::Log),
        None => Ok(()),
    };
    close?;
    log_note?;
    store_close?;
    logger_close
}

/// Assembled storage kept until it can be transferred to the daemon runtime.
pub(crate) struct StartupStorage {
    files: Arc<RuntimeFiles>,
    scheduler: Arc<Scheduler>,
    logger: Logger,
}

impl StartupStorage {
    pub(crate) fn close_storage_and_log(self) -> Result<(), RuntimeError> {
        #[cfg(test)]
        crate::app::test_hooks::inject_delay("storage_close_delay");
        let result = close_storage_and_log(&self.scheduler, Some(self.logger), None);
        drop(self.files);
        result
    }
}

/// Resources retained for the caller when initialization fails.
///
/// The storage slot covers component assembly. Once the runtime owns the
/// storage, the runtime slot can also retain any components that have started.
#[derive(Default)]
pub(crate) struct StartupCleanup {
    pub(crate) storage: Option<StartupStorage>,
    pub(crate) runtime: Option<DaemonRuntime>,
}

/// Debug view of the bounded mapping management handle.
struct DebugTcpMappingHandle(crate::tcp::management::TcpMappingHandle);

impl fmt::Debug for DebugTcpMappingHandle {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("TcpMappingHandle")
            .finish_non_exhaustive()
    }
}

struct StartupOwner<'a> {
    lock: InstanceLock,
    process: Option<Arc<nexcab_gateway::StopCoordinator>>,
    cleanup: &'a mut StartupCleanup,
}

/// Shared only by the running instance and its open database handles.
#[derive(Debug)]
pub(crate) struct RuntimeFiles {
    pub(crate) registration: DatabaseRegistration,
    pub(crate) _lock: InstanceLock,
}

/// Initialized daemon runtime state.
#[derive(Debug)]
pub struct DaemonRuntime {
    pub(crate) scheduler: Arc<Scheduler>,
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
    files: Option<Arc<RuntimeFiles>>,
}

impl DaemonRuntime {
    /// Resolves the home directory and initializes the runtime there.
    pub fn initialize(explicit_home: Option<&Path>) -> Result<Self, RuntimeError> {
        let home = HomeLayout::resolve(explicit_home)?;
        Self::initialize_in(home)
    }

    /// Initializes the runtime inside an already resolved home layout.
    pub fn initialize_in(home: HomeLayout) -> Result<Self, RuntimeError> {
        let mut cleanup = StartupCleanup::default();
        let result = Self::initialize_with_stop(home, None, &mut cleanup);
        let closed = if let Some(mut runtime) = cleanup.runtime {
            runtime.shutdown()
        } else if let Some(storage) = cleanup.storage {
            storage.close_storage_and_log()
        } else {
            Ok(())
        };
        if let Err(error) = closed {
            eprintln!("nexcabd: startup cleanup failed: {error}");
        }
        result
    }

    pub(crate) fn initialize_process(
        explicit_home: Option<&Path>,
        process: Arc<nexcab_gateway::StopCoordinator>,
        cleanup: &mut StartupCleanup,
    ) -> Result<Self, RuntimeError> {
        Self::initialize_with_stop(HomeLayout::resolve(explicit_home)?, Some(process), cleanup)
    }

    fn initialize_with_stop(
        home: HomeLayout,
        process: Option<Arc<nexcab_gateway::StopCoordinator>>,
        cleanup: &mut StartupCleanup,
    ) -> Result<Self, RuntimeError> {
        // Step 0: read-only path safety before any write or lock.
        let root_state = inspect_directory(home.root(), DirectoryPolicy::NotGroupOrWorldWritable)?;
        // Windows pins every ancestor during inspection. A missing root
        // implies missing data, and creation checks both paths again.
        let data_state = if root_state == DirectoryState::Missing {
            DirectoryState::Missing
        } else {
            inspect_directory(&home.data_dir(), DirectoryPolicy::NotGroupOrWorldWritable)?
        };
        let check_guard =
            || match fs::symlink_metadata(home.data_dir().join(UPGRADE_INCOMPLETE_MARKER)) {
                Ok(_) => Err(RuntimeError::UpgradeIncomplete {
                    marker: home.data_dir().join(UPGRADE_INCOMPLETE_MARKER),
                }),
                Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
                Err(error) => Err(RuntimeError::Io(error)),
            };
        check_guard()?;
        if root_state == DirectoryState::Missing || data_state == DirectoryState::Missing {
            // Minimal private directories are the only pre-lock side effect.
            home.ensure_minimal_directories()?;
        }
        let owner = StartupOwner {
            lock: InstanceLock::acquire(&home.lock_path())?,
            process,
            cleanup,
        };
        check_guard()?;
        match storage::inspect_target(&home.database_path())? {
            TargetState::Existing => initialize_existing(home, owner),
            TargetState::Missing => initialize_new(home, owner),
        }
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
            software_version: nexcab_platform::SOFTWARE_VERSION.to_owned(),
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
        #[cfg(test)]
        if (message.starts_with("gateway shutdown sequence:")
            && crate::app::test_hooks::fault_enabled("shutdown_sequence_log"))
            || (message.starts_with("shutdown: admin endpoint released")
                && crate::app::test_hooks::fault_enabled("admin_release_log"))
        {
            return Err(RuntimeError::Log(LogError::Io(io::Error::other(
                "injected shutdown log failure",
            ))));
        }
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

    pub(crate) fn node_failure_flag(&self) -> Option<Arc<std::sync::atomic::AtomicBool>> {
        self.node_service
            .as_ref()
            .map(EnrollmentService::failure_flag)
    }

    fn start_components(
        &mut self,
        mapping_commands: tokio::sync::mpsc::Receiver<crate::tcp::management::TcpMappingCommand>,
    ) -> Result<(), RuntimeError> {
        let allocator =
            crate::tcp::runtime::Allocator::attached(self.config.tcp_pool, &self.scheduler);
        let node_service = EnrollmentService::spawn_with_coordinators(
            &self.config,
            &self.nodes,
            &self.identity,
            Duration::from_secs(5),
            Some(self.home.log_path()),
            Some(Arc::clone(&self.directory_sync)),
            Some(Arc::clone(&self.health)),
            Some(Arc::clone(&self.invoke)),
            Some((Arc::clone(&self.tcp), allocator, mapping_commands)),
        )
        .map_err(RuntimeError::NodeService)?;
        let listening = node_service
            .local_addrs()
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        let message = format!(
            "node enrollment listening: {listening} node_id={}",
            node_service.node_id()
        );
        self.node_service = Some(node_service);
        self.health_probe = Some(
            HealthProbeService::spawn(
                Arc::clone(&self.health),
                Arc::clone(&self.services),
                Duration::from_millis(HEALTH_PROBE_INTERVAL_MS),
                Duration::from_millis(HEALTH_PROBE_TIMEOUT_MS),
            )
            .map_err(RuntimeError::HealthProbe)?,
        );
        self.log_info_flush(&message)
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
        self.scheduler.close();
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
            _files: self.files.clone(),
            scheduler: Arc::clone(&self.scheduler),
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
            self.files = None;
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
        self.files = None;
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

fn initialize_existing(
    home: HomeLayout,
    owner: StartupOwner<'_>,
) -> Result<DaemonRuntime, RuntimeError> {
    let database_path = home.database_path();
    let preflight = DatabasePreflight::for_runtime(&database_path)?;
    // Identity file must exist and be valid before ownership comparison; an
    // existing database never generates a new identity.
    let identity = Identity::load_existing(&home.identity_dir())?;
    if preflight.local_node_id() != identity.node_id() {
        return Err(RuntimeError::OwnershipMismatch {
            stored: preflight.local_node_id().to_owned(),
            current: identity.node_id().to_owned(),
        });
    }
    let layout = validate_config_read_only(&home)?;
    validate_read_only_layout(&home, layout)?;
    preflight.recheck()?;

    // First visible write stage: create missing layout directories/config and
    // open the log.
    home.prepare()?;
    ensure_config_file(&home.config_path(), ServiceLayout::Flat)?;
    let config = load_config(&home.config_path())?;
    let mut logger = Logger::open(&home.log_path())?;
    write_startup_header(&mut logger, &home, &config, &identity)?;
    complete_runtime(home, owner, preflight, identity, config, logger, None)
}

fn initialize_new(
    home: HomeLayout,
    owner: StartupOwner<'_>,
) -> Result<DaemonRuntime, RuntimeError> {
    let configured = validate_config_read_only(&home)?;
    if configured == ServiceLayout::Tree {
        validate_services_read_only(&home, configured)?;
    }
    // Opt in automatically only for a new service directory. Recreating a
    // missing config for an existing layout cannot activate ignored files.
    let layout = match fs::symlink_metadata(home.services_dir()) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => ServiceLayout::Tree,
        _ => ServiceLayout::Flat,
    };
    // Full private layout, config, identity, staging database, hard-link commit.
    home.prepare()?;
    ensure_config_file(&home.config_path(), layout)?;
    let config = load_config(&home.config_path())?;
    let identity = Identity::load_or_create(&home.identity_dir())?;

    let temp_path = crate::atomic::next_temp_path(&home.data_dir());
    if let Err(error) = storage::create_database(&temp_path, identity.node_id()) {
        let residual = cleanup_temp(&temp_path);
        return Err(RuntimeError::CreateDatabase {
            error: StoreError::Storage(error),
            residual_temp: residual,
        });
    }
    let database_path = home.database_path();
    let published = publish_staged_database(&temp_path, &database_path, cleanup_temp);
    let residual_after_commit = match published {
        StagedPublish::Published { residual_temp } => residual_temp,
        StagedPublish::AlreadyExists { residual_temp } => {
            return finish_already_exists(home, owner, residual_temp);
        }
        StagedPublish::Failed {
            error,
            residual_temp,
        } => {
            return Err(RuntimeError::CreateDatabase {
                error: StoreError::Storage(StorageError::Io(error)),
                residual_temp,
            });
        }
    };
    let preflight = DatabasePreflight::for_runtime(&database_path)?;
    if preflight.local_node_id() != identity.node_id() {
        return Err(RuntimeError::OwnershipMismatch {
            stored: preflight.local_node_id().to_owned(),
            current: identity.node_id().to_owned(),
        });
    }
    let mut logger = Logger::open(&home.log_path())?;
    write_startup_header(&mut logger, &home, &config, &identity)?;
    complete_runtime(
        home,
        owner,
        preflight,
        identity,
        config,
        logger,
        residual_after_commit,
    )
}

enum StagedPublish {
    Published {
        residual_temp: Option<PathBuf>,
    },
    AlreadyExists {
        residual_temp: Option<PathBuf>,
    },
    Failed {
        error: io::Error,
        residual_temp: Option<PathBuf>,
    },
}

/// Publishes a validated staging database with an exclusive hard link.
///
/// The hard link is the commit point. After a successful link, temp cleanup
/// failure is reported as a residual path but does not fail startup. On
/// `AlreadyExists` or any other link error the cleanup result is returned for
/// the caller's controlled-failure or defense path.
fn publish_staged_database(
    temp_path: &Path,
    database_path: &Path,
    cleanup: impl FnOnce(&Path) -> Option<PathBuf>,
) -> StagedPublish {
    match fs::hard_link(temp_path, database_path) {
        Ok(()) => {
            let residual_temp = cleanup(temp_path);
            if let Some(parent) = database_path.parent() {
                crate::atomic::sync_directory(parent);
            }
            StagedPublish::Published { residual_temp }
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let residual_temp = cleanup(temp_path);
            StagedPublish::AlreadyExists { residual_temp }
        }
        Err(error) => {
            let residual_temp = cleanup(temp_path);
            StagedPublish::Failed {
                error,
                residual_temp,
            }
        }
    }
}

/// Defense path for an external writer that raced the exclusive hard link.
fn finish_already_exists(
    home: HomeLayout,
    owner: StartupOwner<'_>,
    residual_temp: Option<PathBuf>,
) -> Result<DaemonRuntime, RuntimeError> {
    let residual_for_error = residual_temp.clone();
    let result = (move || -> Result<DaemonRuntime, RuntimeError> {
        let preflight = DatabasePreflight::for_runtime(&home.database_path())?;
        // Structure/validation first, then identity file availability/format,
        // then ownership consistency.
        let identity = Identity::load_existing(&home.identity_dir())?;
        if preflight.local_node_id() != identity.node_id() {
            return Err(RuntimeError::OwnershipMismatch {
                stored: preflight.local_node_id().to_owned(),
                current: identity.node_id().to_owned(),
            });
        }
        let layout = validate_config_read_only(&home)?;
        validate_read_only_layout(&home, layout)?;
        preflight.recheck()?;
        home.prepare()?;
        ensure_config_file(&home.config_path(), ServiceLayout::Flat)?;
        let config = load_config(&home.config_path())?;
        let mut logger = Logger::open(&home.log_path())?;
        write_startup_header(&mut logger, &home, &config, &identity)?;
        complete_runtime(
            home,
            owner,
            preflight,
            identity,
            config,
            logger,
            residual_temp,
        )
    })();
    match result {
        Ok(runtime) => Ok(runtime),
        Err(error) => match residual_for_error {
            Some(path) if !matches!(error, RuntimeError::ResidualTemp { .. }) => {
                Err(RuntimeError::ResidualTemp {
                    path,
                    source: Box::new(error),
                })
            }
            _ => Err(error),
        },
    }
}

fn complete_runtime(
    home: HomeLayout,
    owner: StartupOwner<'_>,
    preflight: DatabasePreflight,
    identity: Identity,
    config: DaemonConfig,
    mut logger: Logger,
    residual_temp: Option<PathBuf>,
) -> Result<DaemonRuntime, RuntimeError> {
    if let Some(path) = residual_temp {
        logger.warn(&format!(
            "temporary file cleanup failed: {}",
            path.display()
        ))?;
    }
    let file_identity = preflight.file_identity();
    let stored_node_id = preflight.local_node_id().to_owned();
    if stored_node_id != identity.node_id() {
        return Err(RuntimeError::OwnershipMismatch {
            stored: stored_node_id,
            current: identity.node_id().to_owned(),
        });
    }
    preflight.recheck()?;
    let (connection, schema_version, _) = preflight.into_connection()?;
    let (scheduler, files) = Scheduler::for_files(
        owner.lock,
        connection,
        &home.database_path(),
        &file_identity,
    )?;
    let storage = owner.cleanup.storage.insert(StartupStorage {
        files,
        scheduler: Arc::new(scheduler),
        logger,
    });
    storage.files.registration.private()?;
    Arc::get_mut(&mut storage.scheduler)
        .expect("unpublished startup pool")
        .configure_pool(&home.database_path(), &file_identity)?;
    let scheduler = &storage.scheduler;
    if let Some(process) = owner.process {
        scheduler.observe_stop(process);
    }
    let logger = &mut storage.logger;
    logger.info(&format!("storage ready: schema_version={schema_version}"))?;
    let store = DirectoryStore::from_database(
        Database::attached(scheduler, Role::Directory),
        schema_version,
    );
    let enrollment_store = Arc::new(std::sync::Mutex::new(EnrollmentStore::attached(scheduler)));
    let nodes = Arc::new(NodeManager::new(enrollment_store, &identity)?);

    let (services, route_changes) = ServiceRegistry::open_with_layout(
        home.services_dir(),
        ROUTE_NOTIFICATION_QUEUE_CAPACITY,
        config.service_layout,
    )?;
    let snapshot = services.current_snapshot();
    logger.info(&format!(
        "services ready: groups={} snapshot_version={}",
        snapshot.groups().len(),
        snapshot.version()
    ))?;
    let directory_sync = Arc::new(DirectorySyncCoordinator::attached(
        identity.node_id(),
        scheduler,
    ));
    let health = Arc::new(HealthCoordinator::attached(identity.node_id(), scheduler));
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

    let (tcp_mappings, mapping_commands) = crate::tcp::management::command_channel();
    let gateway_routes = Arc::new(RegistryRouteSource::new(
        Arc::clone(&services),
        Some(route_changes),
    ));

    let StartupStorage {
        files,
        scheduler,
        logger,
    } = owner.cleanup.storage.take().expect("startup storage");
    let mut runtime = DaemonRuntime {
        scheduler,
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
        health_probe: None,
        node_service: None,
        files: Some(files),
    };
    if let Err(error) = runtime.start_components(mapping_commands) {
        owner.cleanup.runtime = Some(runtime);
        return Err(error);
    }
    Ok(runtime)
}

fn write_startup_header(
    logger: &mut Logger,
    home: &HomeLayout,
    config: &DaemonConfig,
    identity: &Identity,
) -> Result<(), RuntimeError> {
    logger.info(&format!("startup: home {}", home.root().display()))?;
    logger.info(&format!("daemon name: {}", config.name))?;
    if let Some(warning) = config.gateway_exposure_warning() {
        logger.warn(&warning)?;
    }
    logger.info(&format!(
        "identity {}: node_id={}",
        if identity.created() {
            "created"
        } else {
            "loaded"
        },
        identity.node_id()
    ))?;
    Ok(())
}

fn cleanup_temp(path: &Path) -> Option<PathBuf> {
    match fs::remove_file(path) {
        Ok(()) => None,
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(_) => Some(path.to_path_buf()),
    }
}

fn validate_config_read_only(home: &HomeLayout) -> Result<ServiceLayout, RuntimeError> {
    let path = home.config_path();
    match fs::symlink_metadata(&path) {
        Ok(metadata) if !metadata.file_type().is_file() => {
            return Err(RuntimeError::ConfigNotAFile(path));
        }
        Ok(_) => {
            return Ok(load_config(&path)?.service_layout);
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(RuntimeError::Io(error)),
    }
    Ok(ServiceLayout::Flat)
}

fn validate_services_read_only(
    home: &HomeLayout,
    layout: ServiceLayout,
) -> Result<(), RuntimeError> {
    if inspect_directory(
        &home.services_dir(),
        DirectoryPolicy::NotGroupOrWorldWritable,
    )? == DirectoryState::Present
    {
        // Strict service-file validation is read-only and must pass before
        // the first visible write.
        let _ = ServiceRegistry::open_with_layout(
            home.services_dir(),
            ROUTE_NOTIFICATION_QUEUE_CAPACITY,
            layout,
        )?;
    }
    Ok(())
}

fn validate_read_only_layout(home: &HomeLayout, layout: ServiceLayout) -> Result<(), RuntimeError> {
    validate_services_read_only(home, layout)?;
    if inspect_directory(&home.logs_dir(), DirectoryPolicy::NotGroupOrWorldWritable)?
        == DirectoryState::Present
    {
        match fs::symlink_metadata(home.log_path()) {
            Ok(metadata) if !metadata.file_type().is_file() => {
                return Err(RuntimeError::Log(LogError::NotAFile(home.log_path())));
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(RuntimeError::Io(error)),
        }
    }
    let _ = inspect_directory(&home.cache_dir(), DirectoryPolicy::NotGroupOrWorldWritable)?;
    Ok(())
}

fn ensure_config_file(path: &Path, layout: ServiceLayout) -> Result<(), RuntimeError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.file_type().is_file() => {
            return Err(RuntimeError::ConfigNotAFile(path.to_path_buf()));
        }
        Ok(_) => return Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(RuntimeError::Io(error)),
    }
    write_new_file::<RuntimeError>(path, 0o600, |file| {
        use std::io::Write as _;
        file.write_all(INITIAL_CONFIG_CONTENT.as_bytes())?;
        if layout == ServiceLayout::Tree {
            file.write_all(
                b"\n# Discover service definitions in subdirectories.\nservice_layout = \"tree\"\n",
            )?;
        }
        Ok(())
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_NODE_ID: &str = "a3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn thread_wait_collects_completion_on_deadline() {
        let deadline = Instant::now();
        let mut checks = [false, true].into_iter();

        assert!(poll_thread_completion(
            deadline,
            || checks.next().expect("unexpected completion check"),
            || deadline,
            |_| panic!("must not sleep at the deadline"),
        ));
        assert_eq!(checks.next(), None);
    }

    #[test]
    fn thread_wait_reports_incomplete_on_deadline() {
        let deadline = Instant::now();
        let mut checks = [false, false].into_iter();

        assert!(!poll_thread_completion(
            deadline,
            || checks.next().expect("unexpected completion check"),
            || deadline,
            |_| panic!("must not sleep at the deadline"),
        ));
        assert_eq!(checks.next(), None);
    }

    #[test]
    fn thread_wait_caps_sleep_by_remaining_budget() {
        let poll_interval = Duration::from_millis(1);
        let tail = Duration::from_micros(300);
        let start = Instant::now();
        let deadline = start + poll_interval + tail;
        let mut times = [start, start + poll_interval, deadline].into_iter();
        let mut sleeps = Vec::new();

        assert!(!poll_thread_completion(
            deadline,
            || false,
            || times.next().expect("unexpected time check"),
            |duration| sleeps.push(duration),
        ));
        assert_eq!(sleeps, [poll_interval, tail]);
    }

    fn valid_staging(path: &Path) {
        storage::create_database(path, TEST_NODE_ID).expect("create staging database");
    }

    #[test]
    fn publish_commit_cleanup_failure_continues_and_reports_residual() {
        let temp = tempfile::tempdir().expect("temp");
        let staging = temp.path().join(".nexcab-tmp-test.tmp");
        let target = temp.path().join("nexcab.sqlite");
        valid_staging(&staging);
        let outcome = publish_staged_database(&staging, &target, |path| Some(path.to_path_buf()));
        match outcome {
            StagedPublish::Published { residual_temp } => {
                assert_eq!(residual_temp.as_deref(), Some(staging.as_path()));
            }
            _ => panic!("expected published outcome"),
        }
        assert!(staging.exists(), "injected cleanup failure keeps temp");
        assert!(target.exists(), "commit point succeeded");
        let preflight = DatabasePreflight::open(&target).expect("published database is valid");
        assert_eq!(preflight.local_node_id(), TEST_NODE_ID);
    }

    #[test]
    fn publish_already_exists_cleanup_failure_preserves_external_target() {
        let temp = tempfile::tempdir().expect("temp");
        let staging = temp.path().join(".nexcab-tmp-test.tmp");
        let target = temp.path().join("nexcab.sqlite");
        valid_staging(&staging);
        storage::create_database(&target, &"b".repeat(64)).expect("external database");
        let target_before = fs::read(&target).expect("read target");
        let outcome = publish_staged_database(&staging, &target, |path| Some(path.to_path_buf()));
        match outcome {
            StagedPublish::AlreadyExists { residual_temp } => {
                assert_eq!(residual_temp.as_deref(), Some(staging.as_path()));
            }
            _ => panic!("expected already-exists outcome"),
        }
        assert_eq!(fs::read(&target).expect("target unchanged"), target_before);
        assert!(staging.exists());
    }

    #[test]
    fn publish_link_failure_reports_residual_and_leaves_target_absent() {
        let temp = tempfile::tempdir().expect("temp");
        let staging = temp.path().join(".nexcab-tmp-test.tmp");
        let missing_parent_target = temp.path().join("missing").join("nexcab.sqlite");
        valid_staging(&staging);
        let outcome = publish_staged_database(&staging, &missing_parent_target, cleanup_temp);
        match outcome {
            StagedPublish::Failed { residual_temp, .. } => {
                assert!(residual_temp.is_none(), "cleanup succeeded")
            }
            _ => panic!("expected failed outcome"),
        }
        assert!(!missing_parent_target.exists());
        assert!(!staging.exists());
    }

    #[test]
    fn cleanup_temp_reports_residual_path_when_removal_fails() {
        let temp = tempfile::tempdir().expect("temp");
        let directory = temp.path().join("residual-dir");
        fs::create_dir(&directory).expect("directory");
        assert_eq!(cleanup_temp(&directory), Some(directory.clone()));
        assert!(directory.exists());
        assert_eq!(cleanup_temp(&temp.path().join("absent")), None);
    }

    #[test]
    fn ensure_config_file_creates_template_once_and_preserves_existing() {
        let temp = tempfile::tempdir().expect("temp");
        let home = temp.path().join("home");
        fs::create_dir_all(&home).expect("home");
        let config = home.join("config.toml");
        ensure_config_file(&config, ServiceLayout::Flat).expect("create template");
        assert_eq!(
            fs::read_to_string(&config).expect("config"),
            INITIAL_CONFIG_CONTENT
        );
        fs::write(&config, "[daemon]\nport = 5023\n").expect("custom config");
        ensure_config_file(&config, ServiceLayout::Flat).expect("existing config accepted");
        assert_eq!(
            fs::read_to_string(&config).expect("config"),
            "[daemon]\nport = 5023\n"
        );
        fs::write(&config, b"custom").expect("custom");
        fs::remove_file(&config).expect("remove");
        fs::create_dir(&config).expect("bad config path");
        assert!(matches!(
            ensure_config_file(&config, ServiceLayout::Flat),
            Err(RuntimeError::ConfigNotAFile(_))
        ));
    }

    #[test]
    fn upgrade_guard_blocks_missing_database_initialization_before_writes() {
        let temp = tempfile::tempdir().expect("temp");
        let home_root = temp.path().join("home");
        let data_dir = home_root.join("data");
        for dir in [&home_root, &data_dir] {
            nexcab_platform::ensure_directory(dir, nexcab_platform::DirectoryPolicy::OwnerOnly)
                .expect("private directory");
        }
        let guard = data_dir.join(UPGRADE_INCOMPLETE_MARKER);
        fs::write(&guard, b"incomplete\n").expect("guard");
        let layout = HomeLayout::from_root(home_root.clone()).expect("layout");
        let error = match DaemonRuntime::initialize_in(layout) {
            Ok(_) => panic!("guarded startup must not initialize a new database"),
            Err(error) => error,
        };
        assert!(matches!(error, RuntimeError::UpgradeIncomplete { .. }));
        assert!(
            error
                .to_string()
                .contains("upgrade or switch is incomplete"),
            "error explains the guard: {error}"
        );
        assert!(
            !data_dir.join("nexcab.sqlite").exists(),
            "no empty database created"
        );
        assert!(
            !data_dir.join("nexcab.lock").exists(),
            "guard checked before instance lock"
        );
        assert!(guard.exists(), "guard marker is preserved");
        assert!(
            !home_root.join("config.toml").exists(),
            "no default config created"
        );
        fs::write(data_dir.join("nexcab.sqlite"), b"old").expect("database");
        fs::write(home_root.join("config.toml"), b"new").expect("config");
        assert!(matches!(
            DaemonRuntime::initialize_in(HomeLayout::from_root(home_root).expect("layout")),
            Err(RuntimeError::UpgradeIncomplete { .. })
        ));
    }

    #[test]
    fn create_database_failure_display_includes_residual_path() {
        let error = RuntimeError::CreateDatabase {
            error: StoreError::Storage(StorageError::Io(io::Error::other("boom"))),
            residual_temp: Some(PathBuf::from("/tmp/.nexcab-tmp-residual.tmp")),
        };
        let text = error.to_string();
        assert!(text.contains("boom"));
        assert!(text.contains(".nexcab-tmp-residual.tmp"));
        let wrapped = RuntimeError::ResidualTemp {
            path: PathBuf::from("/tmp/.nexcab-tmp-residual.tmp"),
            source: Box::new(error),
        };
        assert!(wrapped.to_string().contains("residual temporary file"));
    }
}
