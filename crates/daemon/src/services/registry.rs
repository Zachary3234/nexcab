//! Serialized service configuration commits, immutable snapshot publication,
//! and bounded module notifications.

use std::collections::BTreeMap;
use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex, RwLock};

use nexcab_core::{RouteSnapshot, ServiceGroup, ValidationError, validate_group_id};
use nexcab_gateway::WsEntrySessions;

use crate::atomic::{write_new_file, write_replace_file};
use crate::services::config::{parse_service_group, render_enabled_update};
use crate::services::{ServiceError, map_validation_error};

/// Default capacity of the bounded route-change notification queue.
pub const DEFAULT_NOTIFICATION_QUEUE_CAPACITY: usize = 32;
/// Alias used by the runtime when creating the daemon queue.
pub const ROUTE_NOTIFICATION_QUEUE_CAPACITY: usize = DEFAULT_NOTIFICATION_QUEUE_CAPACITY;

/// Observable outcome of delivering one route-change notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotificationOutcome {
    /// The hint was placed in the bounded queue; this does not mean any module
    /// has consumed it yet.
    Enqueued,
    /// The bounded queue was full; the hint was dropped without blocking or
    /// rolling back the committed snapshot.
    QueueFull,
    /// The consumer receiver was closed; the hint was dropped without blocking
    /// or rolling back the committed snapshot.
    ReceiverClosed,
}

impl NotificationOutcome {
    /// Returns the stable lowercase name used in the management protocol.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enqueued => "enqueued",
            Self::QueueFull => "queue_full",
            Self::ReceiverClosed => "receiver_closed",
        }
    }
}

impl fmt::Display for NotificationOutcome {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Kind of committed service configuration change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteChangeKind {
    /// A new group was added.
    Add,
    /// An existing group was replaced.
    Update,
    /// A group was removed.
    Remove,
    /// A group was enabled.
    Enable,
    /// A group was disabled.
    Disable,
    /// The service directory was reloaded.
    Reload,
}

/// Notification sent to modules after a new snapshot is published.
#[derive(Debug, Clone)]
pub struct RouteChangeNotification {
    /// Kind of configuration change.
    pub kind: RouteChangeKind,
    /// Affected group id for per-group changes.
    pub group_id: Option<String>,
    /// Published immutable snapshot.
    pub snapshot: Arc<RouteSnapshot>,
}

impl RouteChangeNotification {
    /// Returns the published snapshot version.
    pub fn version(&self) -> u64 {
        self.snapshot.version()
    }
}

/// Non-blocking consumer end of the bounded route-change notification queue.
///
/// Notifications are advisory hints and are not guaranteed to be delivered for
/// every commit. Consumer contract:
/// 1. On first read (and before relying on hints), call [`Self::sync_latest`]
///    to obtain the current published snapshot from the registry.
/// 2. Consume available hints with [`Self::try_recv`]; a hint carries the
///    immutable snapshot version it was published for. Ignore stale versions.
/// 3. After draining available hints, or whenever a commit reported
///    `queue_full`, call [`Self::sync_latest`] again to recover the latest
///    published snapshot, including changes whose hints were dropped.
///
/// The daemon runtime keeps this consumer without draining it automatically;
/// future modules must follow the contract above.
#[derive(Debug)]
pub struct RouteChangeConsumer {
    receiver: Mutex<Receiver<RouteChangeNotification>>,
}

impl RouteChangeConsumer {
    fn new(receiver: Receiver<RouteChangeNotification>) -> Self {
        Self {
            receiver: Mutex::new(receiver),
        }
    }

    /// Returns one queued hint without blocking, or `None` when no hint is
    /// currently pending. Absence of a hint does not mean no newer snapshot
    /// exists; use [`Self::sync_latest`] to reconcile.
    pub fn try_recv(&self) -> Option<RouteChangeNotification> {
        match self.receiver.lock() {
            Ok(receiver) => receiver.try_recv().ok(),
            Err(poisoned) => poisoned.into_inner().try_recv().ok(),
        }
    }

    /// Discards queued hints and returns the registry's current published
    /// snapshot. Use for the first read and after queue overflow or after
    /// consuming pending hints to recover the latest state.
    pub fn sync_latest(&self, registry: &ServiceRegistry) -> Arc<RouteSnapshot> {
        {
            let receiver = match self.receiver.lock() {
                Ok(receiver) => receiver,
                Err(poisoned) => poisoned.into_inner(),
            };
            while receiver.try_recv().is_ok() {}
        }
        registry.current_snapshot()
    }
}

/// Result of one serialized configuration commit.
#[derive(Debug, Clone)]
pub struct CommitOutcome {
    /// Snapshot version after the committed change.
    pub snapshot_version: u64,
    /// Notification delivery outcome after snapshot publication.
    pub notification: NotificationOutcome,
}

pub(crate) trait ServiceFileStore: Send + Sync {
    fn load_all(&self) -> Result<Vec<(String, String)>, ServiceError>;
    fn read(&self, group_id: &str) -> Result<Option<String>, ServiceError>;
    fn create(&self, group_id: &str, content: &str) -> Result<bool, ServiceError>;
    fn replace(&self, group_id: &str, content: &str) -> Result<(), ServiceError>;
    fn remove(&self, group_id: &str) -> Result<bool, ServiceError>;
}

#[derive(Debug)]
struct TomlFileStore {
    directory: PathBuf,
}

impl TomlFileStore {
    fn path_for(&self, group_id: &str) -> Result<PathBuf, ServiceError> {
        validate_group_id(group_id).map_err(|_| ServiceError::InvalidGroupId {
            group_id: group_id.to_owned(),
        })?;
        Ok(self.directory.join(format!("{group_id}.toml")))
    }

    fn io_error(group_id: &str, operation: &str, error: io::Error) -> ServiceError {
        ServiceError::CommitFailed {
            group_id: group_id.to_owned(),
            message: format!("{operation} failed: {error}"),
        }
    }
}

impl ServiceFileStore for TomlFileStore {
    fn load_all(&self) -> Result<Vec<(String, String)>, ServiceError> {
        let entries = fs::read_dir(&self.directory)
            .map_err(|error| Self::io_error("", "read service directory", error))?;
        let mut groups = Vec::new();
        for entry in entries {
            let entry =
                entry.map_err(|error| Self::io_error("", "read service directory", error))?;
            let file_name = entry.file_name();
            let Some(file_name) = file_name.to_str() else {
                return Err(ServiceError::CommitFailed {
                    group_id: String::new(),
                    message: "service file name is not valid UTF-8".to_owned(),
                });
            };
            let Some(group_id) = file_name.strip_suffix(".toml") else {
                continue;
            };
            validate_group_id(group_id).map_err(|_| ServiceError::InvalidGroupId {
                group_id: group_id.to_owned(),
            })?;
            let path = entry.path();
            let metadata = fs::symlink_metadata(&path)
                .map_err(|error| Self::io_error(group_id, "inspect service file", error))?;
            if !metadata.file_type().is_file() {
                return Err(ServiceError::CommitFailed {
                    group_id: group_id.to_owned(),
                    message: "service path is not a regular file".to_owned(),
                });
            }
            let content = fs::read_to_string(&path)
                .map_err(|error| Self::io_error(group_id, "read service file", error))?;
            groups.push((group_id.to_owned(), content));
        }
        groups.sort_by(|left, right| left.0.cmp(&right.0));
        Ok(groups)
    }

    fn read(&self, group_id: &str) -> Result<Option<String>, ServiceError> {
        let path = self.path_for(group_id)?;
        match fs::symlink_metadata(&path) {
            Ok(metadata) => {
                if !metadata.file_type().is_file() {
                    return Err(ServiceError::CommitFailed {
                        group_id: group_id.to_owned(),
                        message: "service path is not a regular file".to_owned(),
                    });
                }
                fs::read_to_string(&path)
                    .map(Some)
                    .map_err(|error| Self::io_error(group_id, "read service file", error))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(Self::io_error(group_id, "inspect service file", error)),
        }
    }

    fn create(&self, group_id: &str, content: &str) -> Result<bool, ServiceError> {
        let path = self.path_for(group_id)?;
        write_new_file::<io::Error>(&path, 0o600, |file| file.write_all(content.as_bytes()))
            .map_err(|error| Self::io_error(group_id, "create service file", error))
    }

    fn replace(&self, group_id: &str, content: &str) -> Result<(), ServiceError> {
        let path = self.path_for(group_id)?;
        write_replace_file::<io::Error>(&path, 0o600, |file| file.write_all(content.as_bytes()))
            .map_err(|error| Self::io_error(group_id, "replace service file", error))
    }

    fn remove(&self, group_id: &str) -> Result<bool, ServiceError> {
        let path = self.path_for(group_id)?;
        match fs::remove_file(&path) {
            Ok(()) => {
                if let Some(parent) = path.parent() {
                    crate::atomic::sync_directory(parent);
                }
                Ok(true)
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(error) => Err(Self::io_error(group_id, "remove service file", error)),
        }
    }
}

struct RegistryState {
    version: u64,
    sender: SyncSender<RouteChangeNotification>,
    loaded_contents: BTreeMap<String, String>,
}

/// Thread-safe local service registry with serialized commits.
///
/// Readers load the current immutable snapshot through an `Arc` clone; they
/// never touch the file store or SQLite. Writers acquire the commit mutex,
/// validate a complete candidate snapshot, persist the authoritative TOML file
/// atomically, advance the version, publish the candidate snapshot, and only
/// then enqueue a bounded notification.
pub struct ServiceRegistry {
    services_dir: PathBuf,
    store: Box<dyn ServiceFileStore>,
    state: Mutex<RegistryState>,
    snapshot: RwLock<Arc<RouteSnapshot>>,
    tcp: Mutex<Option<std::sync::Weak<crate::tcp::forward::TcpCoordinator>>>,
    ws_sessions: Mutex<Option<Arc<WsEntrySessions>>>,
}

impl fmt::Debug for ServiceRegistry {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("ServiceRegistry")
            .field("services_dir", &self.services_dir)
            .field("snapshot_version", &self.snapshot_version())
            .finish_non_exhaustive()
    }
}

impl ServiceRegistry {
    /// Loads the service directory and creates a registry with a bounded
    /// notification queue of `queue_capacity` entries.
    ///
    /// Invalid TOML, duplicate entry ids, overlapping HTTP endpoints, or a
    /// candidate whose list/show responses exceed the admin frame limit fail
    /// the open without modifying any file. The initial restored snapshot has
    /// version `0`.
    pub fn open(
        services_dir: impl Into<PathBuf>,
        queue_capacity: usize,
    ) -> Result<(Self, RouteChangeConsumer), ServiceError> {
        let directory = services_dir.into();
        let store = Box::new(TomlFileStore {
            directory: directory.clone(),
        });
        Self::open_with_store(directory, store, queue_capacity)
    }

    fn open_with_store(
        services_dir: PathBuf,
        store: Box<dyn ServiceFileStore>,
        queue_capacity: usize,
    ) -> Result<(Self, RouteChangeConsumer), ServiceError> {
        if queue_capacity == 0 {
            return Err(ServiceError::InvalidConfig {
                group_id: String::new(),
                reason: "notification queue capacity must be greater than zero".to_owned(),
            });
        }
        let files = store.load_all()?;
        let mut groups = Vec::with_capacity(files.len());
        let mut loaded_contents = BTreeMap::new();
        for (group_id, content) in files {
            groups.push(parse_service_group(&group_id, &content)?);
            loaded_contents.insert(group_id, content);
        }
        let snapshot = build_snapshot(0, groups)?;
        super::view::validate_snapshot_query_responses(&snapshot)?;
        let (sender, receiver) = sync_channel(queue_capacity);
        Ok((
            Self {
                services_dir,
                store,
                state: Mutex::new(RegistryState {
                    version: 0,
                    sender,
                    loaded_contents,
                }),
                snapshot: RwLock::new(Arc::new(snapshot)),
                tcp: Mutex::new(None),
                ws_sessions: Mutex::new(None),
            },
            RouteChangeConsumer::new(receiver),
        ))
    }

    /// Returns the service definition directory.
    pub fn services_dir(&self) -> &Path {
        &self.services_dir
    }

    pub(crate) fn attach_tcp(&self, tcp: &Arc<crate::tcp::forward::TcpCoordinator>) {
        *self.tcp.lock().expect("registry tcp coordinator") = Some(Arc::downgrade(tcp));
    }

    /// Attaches the gateway's live local WebSocket session table.
    ///
    /// After every committed snapshot publication, the registry checks the
    /// table's entries against the new snapshot and closes the sessions of
    /// entries that were removed, disabled, privatized, or lost their
    /// WebSocket policy (frozen contract 裁决 D). The startup path attaches
    /// the table before the gateway starts serving, so no commit can slip
    /// between gateway start and registration.
    pub fn attach_ws_sessions(&self, sessions: Arc<WsEntrySessions>) {
        *self.ws_sessions.lock().expect("registry ws sessions lock") = Some(sessions);
    }

    /// Returns the current immutable route snapshot.
    pub fn current_snapshot(&self) -> Arc<RouteSnapshot> {
        match self.snapshot.read() {
            Ok(guard) => Arc::clone(&guard),
            Err(poisoned) => Arc::clone(&poisoned.into_inner()),
        }
    }

    /// Returns the current snapshot version.
    pub fn snapshot_version(&self) -> u64 {
        self.current_snapshot().version()
    }

    /// Adds a new service group from TOML content.
    pub fn add_group(&self, group_id: &str, content: &str) -> Result<CommitOutcome, ServiceError> {
        let group = parse_service_group(group_id, content)?;
        self.commit_with(|state, current| {
            if current.group(group_id).is_some() {
                return Err(ServiceError::GroupExists {
                    group_id: group_id.to_owned(),
                });
            }
            let mut groups = current.groups().to_vec();
            groups.push(group.clone());
            let next_version = next_version(state.version)?;
            let candidate = build_snapshot(next_version, groups)?;
            super::view::validate_snapshot_commit_responses(&candidate)?;
            if !self.store.create(group_id, content)? {
                return Err(ServiceError::GroupExists {
                    group_id: group_id.to_owned(),
                });
            }
            Ok(PreparedCommit {
                kind: RouteChangeKind::Add,
                group_id: Some(group_id.to_owned()),
                snapshot: candidate,
                loaded_change: LoadedChange::Upsert {
                    group_id: group_id.to_owned(),
                    content: content.to_owned(),
                },
            })
        })
    }

    /// Replaces an existing service group from TOML content.
    pub fn update_group(
        &self,
        group_id: &str,
        content: &str,
    ) -> Result<CommitOutcome, ServiceError> {
        let group = parse_service_group(group_id, content)?;
        self.commit_with(|state, current| {
            if current.group(group_id).is_none() {
                return Err(ServiceError::NotFound {
                    group_id: group_id.to_owned(),
                });
            }
            self.require_loaded_content(state, group_id)?;
            let groups: Vec<ServiceGroup> = current
                .groups()
                .iter()
                .map(|existing| {
                    if existing.group_id == group_id {
                        group.clone()
                    } else {
                        existing.clone()
                    }
                })
                .collect();
            let next_version = next_version(state.version)?;
            let candidate = build_snapshot(next_version, groups)?;
            super::view::validate_snapshot_commit_responses(&candidate)?;
            self.store.replace(group_id, content)?;
            Ok(PreparedCommit {
                kind: RouteChangeKind::Update,
                group_id: Some(group_id.to_owned()),
                snapshot: candidate,
                loaded_change: LoadedChange::Upsert {
                    group_id: group_id.to_owned(),
                    content: content.to_owned(),
                },
            })
        })
    }

    /// Removes an existing service group and its authoritative TOML file.
    pub fn remove_group(&self, group_id: &str) -> Result<CommitOutcome, ServiceError> {
        validate_group_id(group_id).map_err(|_| ServiceError::InvalidGroupId {
            group_id: group_id.to_owned(),
        })?;
        self.commit_with(|state, current| {
            if current.group(group_id).is_none() {
                return Err(ServiceError::NotFound {
                    group_id: group_id.to_owned(),
                });
            }
            self.require_loaded_content(state, group_id)?;
            let groups: Vec<ServiceGroup> = current
                .groups()
                .iter()
                .filter(|group| group.group_id != group_id)
                .cloned()
                .collect();
            let next_version = next_version(state.version)?;
            let candidate = build_snapshot(next_version, groups)?;
            super::view::validate_snapshot_commit_responses(&candidate)?;
            if !self.store.remove(group_id)? {
                return Err(ServiceError::ReloadRequired {
                    group_id: group_id.to_owned(),
                });
            }
            Ok(PreparedCommit {
                kind: RouteChangeKind::Remove,
                group_id: Some(group_id.to_owned()),
                snapshot: candidate,
                loaded_change: LoadedChange::Remove {
                    group_id: group_id.to_owned(),
                },
            })
        })
    }

    /// Enables or disables an existing service group in its authoritative file.
    pub fn set_enabled(
        &self,
        group_id: &str,
        enabled: bool,
    ) -> Result<CommitOutcome, ServiceError> {
        validate_group_id(group_id).map_err(|_| ServiceError::InvalidGroupId {
            group_id: group_id.to_owned(),
        })?;
        self.commit_with(|state, current| {
            if current.group(group_id).is_none() {
                return Err(ServiceError::NotFound {
                    group_id: group_id.to_owned(),
                });
            }
            let content = self.require_loaded_content(state, group_id)?;
            let updated = render_enabled_update(group_id, &content, enabled)?;
            let group = parse_service_group(group_id, &updated)?;
            let groups: Vec<ServiceGroup> = current
                .groups()
                .iter()
                .map(|existing| {
                    if existing.group_id == group_id {
                        group.clone()
                    } else {
                        existing.clone()
                    }
                })
                .collect();
            let next_version = next_version(state.version)?;
            let candidate = build_snapshot(next_version, groups)?;
            super::view::validate_snapshot_commit_responses(&candidate)?;
            self.store.replace(group_id, &updated)?;
            Ok(PreparedCommit {
                kind: if enabled {
                    RouteChangeKind::Enable
                } else {
                    RouteChangeKind::Disable
                },
                group_id: Some(group_id.to_owned()),
                snapshot: candidate,
                loaded_change: LoadedChange::Upsert {
                    group_id: group_id.to_owned(),
                    content: updated,
                },
            })
        })
    }

    /// Re-reads all service files and replaces the snapshot on success.
    ///
    /// External edits require an explicit reload. Any parse, validation, or
    /// conflict failure keeps the previous snapshot and version intact.
    pub fn reload(&self) -> Result<CommitOutcome, ServiceError> {
        self.commit_with(|state, _current| {
            let files = self.store.load_all()?;
            let mut groups = Vec::with_capacity(files.len());
            let mut loaded_contents = BTreeMap::new();
            for (group_id, content) in files {
                groups.push(parse_service_group(&group_id, &content)?);
                loaded_contents.insert(group_id, content);
            }
            let next_version = next_version(state.version)?;
            let candidate = build_snapshot(next_version, groups)?;
            super::view::validate_snapshot_commit_responses(&candidate)?;
            Ok(PreparedCommit {
                kind: RouteChangeKind::Reload,
                group_id: None,
                snapshot: candidate,
                loaded_change: LoadedChange::ReplaceAll(loaded_contents),
            })
        })
    }

    fn require_loaded_content(
        &self,
        state: &RegistryState,
        group_id: &str,
    ) -> Result<String, ServiceError> {
        let expected =
            state
                .loaded_contents
                .get(group_id)
                .ok_or_else(|| ServiceError::CommitFailed {
                    group_id: group_id.to_owned(),
                    message: "loaded service content is unavailable".to_owned(),
                })?;
        match self.store.read(group_id)? {
            Some(actual) if actual == *expected => Ok(actual),
            Some(_) | None => Err(ServiceError::ReloadRequired {
                group_id: group_id.to_owned(),
            }),
        }
    }

    fn commit_with(
        &self,
        prepare: impl FnOnce(&mut RegistryState, &RouteSnapshot) -> Result<PreparedCommit, ServiceError>,
    ) -> Result<CommitOutcome, ServiceError> {
        let mut state = self.state.lock().map_err(|_| ServiceError::CommitFailed {
            group_id: String::new(),
            message: "service registry commit lock is poisoned".to_owned(),
        })?;
        let current = self.current_snapshot();
        let prepared = prepare(&mut state, &current)?;
        match prepared.loaded_change {
            LoadedChange::Upsert { group_id, content } => {
                state.loaded_contents.insert(group_id, content);
            }
            LoadedChange::Remove { group_id } => {
                state.loaded_contents.remove(&group_id);
            }
            LoadedChange::ReplaceAll(contents) => {
                state.loaded_contents = contents;
            }
        }
        let published = Arc::new(prepared.snapshot);
        // Durable persistence already succeeded inside `prepare`. Advance the
        // committed version, publish the immutable snapshot, then enqueue the
        // bounded notification; none of these post-persist steps may fail.
        state.version = published.version();
        let tcp = self
            .tcp
            .lock()
            .expect("registry tcp coordinator")
            .as_ref()
            .and_then(std::sync::Weak::upgrade);
        let admission = tcp.as_ref().map(|tcp| tcp.lock_admission());
        {
            let mut slot = match self.snapshot.write() {
                Ok(guard) => guard,
                Err(poisoned) => poisoned.into_inner(),
            };
            *slot = Arc::clone(&published);
        }
        if let Some(tcp) = &tcp {
            let t0 = tokio::time::Instant::now();
            let mut captured = Vec::new();
            for (_group, entry) in current.iter_entries() {
                if entry.endpoint_type != nexcab_core::EndpointType::TcpPort {
                    continue;
                }
                let unchanged = published.iter_entries().any(|(new_group, new_entry)| {
                    new_entry.entry_id == entry.entry_id
                        && new_entry.endpoint_type == nexcab_core::EndpointType::TcpPort
                        && new_group.enabled
                        && new_entry.effective_visibility(new_group)
                            == nexcab_core::Visibility::Shared
                });
                if !unchanged {
                    captured.extend(tcp.publish_entry_change_locked(&entry.entry_id, t0));
                }
            }
            tcp.schedule_captured(&captured, t0);
        }
        drop(admission);
        // 裁决 D: a commit that removes, disables, privatizes, or withdraws
        // the WebSocket policy of an entry must close the live local
        // WebSocket sessions routed through it. The check runs against the
        // published snapshot after publication, mirroring the TCP entry
        // hook above; closing only wakes relay waiters and never blocks the
        // commit. An entry that stays enabled, shared, HTTP, and WebSocket
        // enabled (for example after an upstream-only update) keeps its
        // sessions.
        if let Some(sessions) = self
            .ws_sessions
            .lock()
            .expect("registry ws sessions lock")
            .as_ref()
        {
            let stale = sessions
                .active_entries()
                .into_iter()
                .filter(|(group_id, entry_id)| {
                    !published.iter_entries().any(|(group, entry)| {
                        group.group_id == *group_id
                            && entry.entry_id == *entry_id
                            && group.enabled
                            && entry.effective_visibility(group) == nexcab_core::Visibility::Shared
                            && entry.endpoint_type == nexcab_core::EndpointType::HttpPath
                            && entry.ws.is_some()
                    })
                })
                .collect::<Vec<_>>();
            for (group_id, entry_id) in stale {
                sessions.close_entry(&group_id, &entry_id);
            }
        }
        let notification = match state.sender.try_send(RouteChangeNotification {
            kind: prepared.kind,
            group_id: prepared.group_id,
            snapshot: published,
        }) {
            Ok(()) => NotificationOutcome::Enqueued,
            Err(TrySendError::Full(_)) => NotificationOutcome::QueueFull,
            Err(TrySendError::Disconnected(_)) => NotificationOutcome::ReceiverClosed,
        };
        Ok(CommitOutcome {
            snapshot_version: state.version,
            notification,
        })
    }
}

struct PreparedCommit {
    kind: RouteChangeKind,
    group_id: Option<String>,
    snapshot: RouteSnapshot,
    loaded_change: LoadedChange,
}

enum LoadedChange {
    Upsert { group_id: String, content: String },
    Remove { group_id: String },
    ReplaceAll(BTreeMap<String, String>),
}

fn next_version(version: u64) -> Result<u64, ServiceError> {
    version
        .checked_add(1)
        .ok_or_else(|| ServiceError::CommitFailed {
            group_id: String::new(),
            message: "snapshot version overflow".to_owned(),
        })
}

fn build_snapshot(version: u64, groups: Vec<ServiceGroup>) -> Result<RouteSnapshot, ServiceError> {
    RouteSnapshot::build(version, groups).map_err(snapshot_error)
}

fn snapshot_error(error: ValidationError) -> ServiceError {
    match &error {
        ValidationError::DuplicateEntryId { .. }
        | ValidationError::EndpointConflict { .. }
        | ValidationError::DuplicateGroupId { .. }
        | ValidationError::CaseInsensitiveGroupCollision { .. } => ServiceError::Conflict {
            message: error.to_string(),
        },
        _ => map_validation_error("", error),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex as StdMutex;

    use super::{NotificationOutcome, ServiceFileStore, ServiceRegistry};
    use crate::services::ServiceError;

    const WEB: &str = r#"
name = "Web"
[[entries]]
id = "api"
endpoint_type = "http_path"
endpoint = "/api/"
upstream = "http://127.0.0.1:8080/"
"#;

    const OTHER: &str = r#"
name = "Other"
[[entries]]
id = "other"
endpoint_type = "http_path"
endpoint = "/other/"
upstream = "127.0.0.1:9090"
"#;

    #[derive(Default)]
    struct FakeStore {
        files: StdMutex<std::collections::BTreeMap<String, String>>,
        fail_create: StdMutex<Option<String>>,
        fail_replace: StdMutex<Option<String>>,
        fail_remove: StdMutex<Option<String>>,
        fail_load: StdMutex<Option<String>>,
    }

    impl FakeStore {
        fn fail_create(&self, group_id: &str) {
            *self.fail_create.lock().expect("lock") = Some(group_id.to_owned());
        }

        fn fail_replace(&self, group_id: &str) {
            *self.fail_replace.lock().expect("lock") = Some(group_id.to_owned());
        }

        fn fail_remove(&self, group_id: &str) {
            *self.fail_remove.lock().expect("lock") = Some(group_id.to_owned());
        }

        fn fail_load(&self) {
            *self.fail_load.lock().expect("lock") = Some("load failed".to_owned());
        }

        fn insert(&self, group_id: &str, content: &str) {
            self.files
                .lock()
                .expect("lock")
                .insert(group_id.to_owned(), content.to_owned());
        }

        fn get(&self, group_id: &str) -> Option<String> {
            self.files.lock().expect("lock").get(group_id).cloned()
        }
    }

    impl ServiceFileStore for FakeStore {
        fn load_all(&self) -> Result<Vec<(String, String)>, ServiceError> {
            if let Some(message) = self.fail_load.lock().expect("lock").clone() {
                return Err(ServiceError::CommitFailed {
                    group_id: String::new(),
                    message,
                });
            }
            Ok(self
                .files
                .lock()
                .expect("lock")
                .iter()
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect())
        }

        fn read(&self, group_id: &str) -> Result<Option<String>, ServiceError> {
            Ok(self.get(group_id))
        }

        fn create(&self, group_id: &str, content: &str) -> Result<bool, ServiceError> {
            if self.fail_create.lock().expect("lock").as_deref() == Some(group_id) {
                return Err(ServiceError::CommitFailed {
                    group_id: group_id.to_owned(),
                    message: "injected create failure".to_owned(),
                });
            }
            let mut files = self.files.lock().expect("lock");
            if files.contains_key(group_id) {
                return Ok(false);
            }
            files.insert(group_id.to_owned(), content.to_owned());
            Ok(true)
        }

        fn replace(&self, group_id: &str, content: &str) -> Result<(), ServiceError> {
            if self.fail_replace.lock().expect("lock").as_deref() == Some(group_id) {
                return Err(ServiceError::CommitFailed {
                    group_id: group_id.to_owned(),
                    message: "injected replace failure".to_owned(),
                });
            }
            let mut files = self.files.lock().expect("lock");
            files.insert(group_id.to_owned(), content.to_owned());
            Ok(())
        }

        fn remove(&self, group_id: &str) -> Result<bool, ServiceError> {
            if self.fail_remove.lock().expect("lock").as_deref() == Some(group_id) {
                return Err(ServiceError::CommitFailed {
                    group_id: group_id.to_owned(),
                    message: "injected remove failure".to_owned(),
                });
            }
            Ok(self.files.lock().expect("lock").remove(group_id).is_some())
        }
    }

    fn registry_with_store(store: FakeStore) -> (ServiceRegistry, super::RouteChangeConsumer) {
        ServiceRegistry::open_with_store(
            std::path::PathBuf::from("/virtual/services"),
            Box::new(store),
            4,
        )
        .expect("open registry")
    }

    #[test]
    fn failed_add_keeps_old_snapshot_and_version() {
        let store = FakeStore::default();
        store.fail_create("web");
        let (registry, _consumer) = registry_with_store(store);
        let before = registry.current_snapshot();
        let error = registry
            .add_group("web", WEB)
            .expect_err("create must fail");
        assert!(matches!(error, ServiceError::CommitFailed { .. }));
        let after = registry.current_snapshot();
        assert!(std::sync::Arc::ptr_eq(&before, &after));
        assert_eq!(after.version(), 0);
        assert!(after.group("web").is_none());
    }

    #[test]
    fn failed_update_keeps_old_snapshot_version_and_content() {
        let store = FakeStore::default();
        store.fail_replace("web");
        store.insert("web", WEB);
        let (registry, _consumer) = registry_with_store(store);
        let before = registry.current_snapshot();
        let error = registry
            .update_group("web", OTHER)
            .expect_err("replace must fail");
        assert!(matches!(error, ServiceError::CommitFailed { .. }));
        let after = registry.current_snapshot();
        assert!(std::sync::Arc::ptr_eq(&before, &after));
        assert_eq!(registry.snapshot_version(), 0);
        let group = after.group("web").expect("old group remains");
        assert_eq!(group.entries[0].entry_id, "api");
    }

    #[test]
    fn failed_remove_keeps_old_snapshot_and_version() {
        let store = FakeStore::default();
        store.fail_remove("web");
        store.insert("web", WEB);
        let (registry, _consumer) = registry_with_store(store);
        let before = registry.current_snapshot();
        let error = registry.remove_group("web").expect_err("remove must fail");
        assert!(matches!(error, ServiceError::CommitFailed { .. }));
        let after = registry.current_snapshot();
        assert!(std::sync::Arc::ptr_eq(&before, &after));
        assert_eq!(registry.snapshot_version(), 0);
        assert!(after.group("web").is_some());
    }

    #[test]
    fn failed_reload_keeps_old_snapshot_and_version() {
        let store = FakeStore::default();
        store.insert("web", WEB);
        let (registry, _consumer) = registry_with_store(store);
        let before = registry.current_snapshot();
        let failing_store = FakeStore::default();
        failing_store.fail_load();
        let error = ServiceRegistry::open_with_store(
            std::path::PathBuf::from("/virtual/services"),
            Box::new(failing_store),
            1,
        )
        .expect_err("load failure must reject startup");
        assert!(matches!(error, ServiceError::CommitFailed { .. }));
        assert_eq!(registry.snapshot_version(), before.version());
    }

    #[test]
    fn queue_full_and_closed_receiver_do_not_roll_back_commits() {
        let store = FakeStore::default();
        let (registry, consumer) = ServiceRegistry::open_with_store(
            std::path::PathBuf::from("/virtual/services"),
            Box::new(store),
            1,
        )
        .expect("open registry");
        let first = registry.add_group("web", WEB).expect("first add");
        assert_eq!(first.snapshot_version, 1);
        assert_eq!(first.notification, NotificationOutcome::Enqueued);
        let second = registry.add_group("other", OTHER).expect("second add");
        assert_eq!(second.snapshot_version, 2);
        assert_eq!(second.notification, NotificationOutcome::QueueFull);
        assert!(registry.current_snapshot().group("other").is_some());
        let received = consumer.try_recv().expect("queued notification");
        assert_eq!(received.version(), 1);
        drop(consumer);
        let third = registry
            .update_group("web", OTHER)
            .expect_err("conflict expected");
        assert!(matches!(third, ServiceError::Conflict { .. }));
        let disabled = registry.set_enabled("web", false).expect("disable");
        assert_eq!(disabled.snapshot_version, 3);
        assert_eq!(disabled.notification, NotificationOutcome::ReceiverClosed);
    }
}
