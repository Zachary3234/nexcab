//! Local alias storage for peer references.
//!
//! An alias maps an ASCII hostname to a full 64-character lowercase
//! hex node id. Aliases live in `aliases.toml` under the node home directory
//! (resolved from `NEXCAB_HOME` or the platform default, because the CLI has
//! no `--home` option). One node has at most one alias and one alias points to
//! at most one node. Alias lookup ignores ASCII case and preserves spelling.
//!
//! The file layout is:
//!
//! ```toml
//! version = 1
//!
//! [aliases]
//! "ai" = "<64 lowercase hex node id>"
//! ```
//!
//! Writes replace the file atomically through a temporary file in the same
//! directory. Any read, validation or write failure leaves the previous file
//! contents untouched.
//!
//! Read-modify-write commands hold an exclusive cross-process lock on
//! `aliases.lock` in the same home directory for the whole load/resolve/
//! assign/save sequence and always reload the latest committed mapping after
//! acquiring the lock. The lock is an operating system file lock that is
//! released automatically when the holding process exits or dies, so a
//! crashed writer never leaves a stale lock behind.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use nexcab_platform::{DirectoryPolicy, HomeError, HomeLayout, ensure_directory};
use toml_edit::{DocumentMut, Item, Value};

use crate::peer::is_full_node_id;

/// Alias file name inside the node home directory.
pub const ALIASES_FILE_NAME: &str = "aliases.toml";
/// Lock file name used for cross-process read-modify-write serialization.
pub const ALIASES_LOCK_FILE_NAME: &str = "aliases.lock";
/// Maximum time a command waits to acquire the alias lock before reporting it
/// busy. Normal local alias writes finish in milliseconds and the lock also
/// covers at most one local admin IPC query; two seconds gives a wide margin
/// for a slow host or daemon while keeping the wait bounded.
pub const ALIAS_LOCK_WAIT: Duration = Duration::from_secs(2);
/// Poll interval while waiting for the alias lock to become available.
const ALIAS_LOCK_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Current alias file schema version.
const ALIASES_VERSION: i64 = 1;
/// Owner-only file mode applied on Unix when the alias file is written.
#[cfg(unix)]
const ALIASES_FILE_MODE: u32 = 0o600;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Errors returned by alias storage operations.
#[derive(Debug)]
pub enum AliasError {
    /// Resolving the node home directory failed.
    Home(HomeError),
    /// A filesystem operation on the alias file or its directory failed.
    Io {
        /// Path involved in the failed operation.
        path: PathBuf,
        /// Underlying I/O error.
        error: io::Error,
    },
    /// The alias file exists but does not match the expected schema.
    InvalidFile {
        /// Alias file path.
        path: PathBuf,
        /// Why the file was rejected.
        reason: String,
    },
    /// The alias name or target node id is invalid.
    InvalidAlias(String),
    /// The alias is already bound to a different node.
    Conflict {
        /// Requested alias.
        alias: String,
        /// Node id that already owns the alias.
        node_id: String,
    },
    /// Another process held the alias lock for the whole bounded wait.
    Busy {
        /// Lock file path.
        path: PathBuf,
        /// How long the command waited for the lock.
        waited: Duration,
    },
}

impl fmt::Display for AliasError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Home(error) => {
                write!(formatter, "cannot resolve the node home directory: {error}")
            }
            Self::Io { path, error } => {
                write!(
                    formatter,
                    "alias store I/O error at {}: {error}",
                    path.display()
                )
            }
            Self::InvalidFile { path, reason } => {
                write!(
                    formatter,
                    "invalid alias store {}: {reason}",
                    path.display()
                )
            }
            Self::InvalidAlias(reason) => write!(formatter, "invalid alias: {reason}"),
            Self::Conflict { alias, node_id } => write!(
                formatter,
                "alias {alias:?} is already assigned to node {node_id}"
            ),
            Self::Busy { path, waited } => write!(
                formatter,
                "alias lock is busy at {}: another process held it for {} ms; retry the command",
                path.display(),
                waited.as_millis()
            ),
        }
    }
}

impl PartialEq for AliasError {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Home(left), Self::Home(right)) => left.to_string() == right.to_string(),
            (
                Self::Io {
                    path: left_path,
                    error: left_error,
                },
                Self::Io {
                    path: right_path,
                    error: right_error,
                },
            ) => left_path == right_path && left_error.kind() == right_error.kind(),
            (
                Self::InvalidFile {
                    path: left_path,
                    reason: left_reason,
                },
                Self::InvalidFile {
                    path: right_path,
                    reason: right_reason,
                },
            ) => left_path == right_path && left_reason == right_reason,
            (Self::InvalidAlias(left), Self::InvalidAlias(right)) => left == right,
            (
                Self::Conflict {
                    alias: left_alias,
                    node_id: left_node,
                },
                Self::Conflict {
                    alias: right_alias,
                    node_id: right_node,
                },
            ) => left_alias == right_alias && left_node == right_node,
            (
                Self::Busy {
                    path: left_path,
                    waited: left_waited,
                },
                Self::Busy {
                    path: right_path,
                    waited: right_waited,
                },
            ) => left_path == right_path && left_waited == right_waited,
            _ => false,
        }
    }
}

impl std::error::Error for AliasError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Home(error) => Some(error),
            Self::Io { error, .. } => Some(error),
            _ => None,
        }
    }
}

/// Aliases follow hostname syntax but never denote an IP address.
pub fn validate_alias(alias: &str) -> Result<(), String> {
    if alias.parse::<std::net::IpAddr>().is_ok() {
        return Err("alias must be a hostname, not an IP address".to_owned());
    }
    nexcab_core::validate_hostname(alias).map_err(|reason| format!("invalid alias: {reason}"))
}

/// Exclusive cross-process lock guarding alias read-modify-write sequences.
///
/// The lock lives on [`ALIASES_LOCK_FILE_NAME`] inside the node home. It is an
/// operating system advisory file lock released when the guard (and its file
/// handle) is dropped or when the process exits or is killed. Keep the guard
/// alive while loading the latest store, deciding the mutation against that
/// latest mapping, and saving it.
#[derive(Debug)]
pub struct AliasLock {
    _file: File,
}

impl AliasLock {
    /// Acquires the lock at the default home path, waiting at most
    /// [`ALIAS_LOCK_WAIT`].
    pub fn acquire_default() -> Result<Self, AliasError> {
        let path = Self::default_path()?;
        Self::acquire_at_with_timeout(&path, ALIAS_LOCK_WAIT)
    }

    /// Returns the default lock file path inside the resolved node home.
    pub fn default_path() -> Result<PathBuf, AliasError> {
        let mut path = AliasStore::default_path()?;
        path.set_file_name(ALIASES_LOCK_FILE_NAME);
        Ok(path)
    }

    /// Acquires the exclusive lock at an explicit path, waiting at most
    /// `timeout` for another process to release it.
    ///
    /// Returns [`AliasError::Busy`] when the lock stays held for the whole
    /// wait; the caller must fail without executing the guarded operation (no
    /// lock bypass, no unlocking another process's lock). Filesystem,
    /// permission and invalid-file failures are reported as their own
    /// [`AliasError`] variants instead of `Busy`.
    pub fn acquire_at_with_timeout(path: &Path, timeout: Duration) -> Result<Self, AliasError> {
        let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        else {
            return Err(AliasError::InvalidFile {
                path: path.to_path_buf(),
                reason: "alias lock path must include a parent directory".to_owned(),
            });
        };
        if path.file_name().is_none() {
            return Err(AliasError::InvalidFile {
                path: path.to_path_buf(),
                reason: "alias lock path must include a file name".to_owned(),
            });
        }
        ensure_directory(parent, DirectoryPolicy::NotGroupOrWorldWritable)
            .map_err(AliasError::Home)?;
        match fs::symlink_metadata(path) {
            Ok(metadata) if !metadata.file_type().is_file() => {
                return Err(AliasError::InvalidFile {
                    path: path.to_path_buf(),
                    reason: "alias lock must be a regular file".to_owned(),
                });
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(AliasError::Io {
                    path: path.to_path_buf(),
                    error,
                });
            }
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(ALIASES_FILE_MODE);
        }
        let file = options.open(path).map_err(|error| AliasError::Io {
            path: path.to_path_buf(),
            error,
        })?;
        let metadata = file.metadata().map_err(|error| AliasError::Io {
            path: path.to_path_buf(),
            error,
        })?;
        if !metadata.file_type().is_file() {
            return Err(AliasError::InvalidFile {
                path: path.to_path_buf(),
                reason: "alias lock must be a regular file".to_owned(),
            });
        }
        let started = Instant::now();
        match lock_exclusive(&file, timeout) {
            Ok(()) => Ok(Self { _file: file }),
            Err(LockError::Busy) => Err(AliasError::Busy {
                path: path.to_path_buf(),
                waited: started.elapsed(),
            }),
            Err(LockError::Io(error)) => Err(AliasError::Io {
                path: path.to_path_buf(),
                error,
            }),
        }
    }
}

enum LockError {
    Busy,
    Io(io::Error),
}

/// Polls the exclusive lock until it is acquired or `timeout` elapses.
fn lock_exclusive(file: &File, timeout: Duration) -> Result<(), LockError> {
    let started = Instant::now();
    lock_with_deadline(
        timeout,
        || try_lock_exclusive(file),
        std::thread::sleep,
        || unlock_exclusive(file),
        || started.elapsed(),
    )
}

/// Deadline-aware lock retry loop.
///
/// The deadline is checked before every retry and again after a successful
/// acquisition. A waiter that slept or was suspended across the deadline must
/// not proceed even if the lock happens to be free when it wakes: a retry that
/// succeeds after expiry releases the freshly acquired lock immediately and
/// still reports [`LockError::Busy`]. A waiter that was still within its wait
/// bound acquires normally.
fn lock_with_deadline(
    timeout: Duration,
    mut try_lock: impl FnMut() -> Result<(), LockError>,
    mut sleep: impl FnMut(Duration),
    mut unlock: impl FnMut(),
    mut elapsed: impl FnMut() -> Duration,
) -> Result<(), LockError> {
    let mut first_attempt = true;
    loop {
        if !first_attempt && elapsed() >= timeout {
            return Err(LockError::Busy);
        }
        first_attempt = false;
        match try_lock() {
            Ok(()) => {
                if elapsed() >= timeout {
                    unlock();
                    return Err(LockError::Busy);
                }
                return Ok(());
            }
            Err(LockError::Busy) => {
                let waited = elapsed();
                if waited >= timeout {
                    return Err(LockError::Busy);
                }
                sleep(ALIAS_LOCK_POLL_INTERVAL.min(timeout.saturating_sub(waited)));
            }
            Err(LockError::Io(error)) => return Err(LockError::Io(error)),
        }
    }
}

#[cfg(unix)]
fn try_lock_exclusive(file: &File) -> Result<(), LockError> {
    use std::os::unix::io::AsRawFd;

    loop {
        let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        if result == 0 {
            return Ok(());
        }
        let error = io::Error::last_os_error();
        match error.raw_os_error() {
            Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN => {
                return Err(LockError::Busy);
            }
            Some(code) if code == libc::EINTR => continue,
            _ => return Err(LockError::Io(error)),
        }
    }
}

#[cfg(unix)]
fn unlock_exclusive(file: &File) {
    use std::os::unix::io::AsRawFd;

    // Best effort: release a freshly acquired lock immediately when the wait
    // bound has already expired, before the guard is discarded.
    let _ = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) };
}

#[cfg(windows)]
fn unlock_exclusive(file: &File) {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::Storage::FileSystem::UnlockFileEx;
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let handle = file.as_raw_handle() as HANDLE;
    let mut overlapped = OVERLAPPED::default();
    let _ = unsafe { UnlockFileEx(handle, 0, u32::MAX, u32::MAX, &mut overlapped) };
}

#[cfg(windows)]
fn try_lock_exclusive(file: &File) -> Result<(), LockError> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::{ERROR_LOCK_VIOLATION, HANDLE};
    use windows_sys::Win32::Storage::FileSystem::{
        LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
    };
    use windows_sys::Win32::System::IO::OVERLAPPED;

    let handle = file.as_raw_handle() as HANDLE;
    let mut overlapped = OVERLAPPED::default();
    let result = unsafe {
        LockFileEx(
            handle,
            LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
            0,
            u32::MAX,
            u32::MAX,
            &mut overlapped,
        )
    };
    if result != 0 {
        return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) {
        Err(LockError::Busy)
    } else {
        Err(LockError::Io(error))
    }
}

/// Persisted alias mappings, keyed by alias.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AliasStore {
    aliases: BTreeMap<String, String>,
}

impl AliasStore {
    /// Returns the default alias file path inside the resolved node home.
    pub fn default_path() -> Result<PathBuf, AliasError> {
        let layout = HomeLayout::resolve(None).map_err(AliasError::Home)?;
        Ok(layout.root().join(ALIASES_FILE_NAME))
    }

    /// Loads the alias store from the default path.
    ///
    /// A missing file yields an empty store. A corrupt or unreadable file is
    /// reported as an error and never silently replaced.
    pub fn load_default() -> Result<Self, AliasError> {
        Self::load_from(&Self::default_path()?)
    }

    /// Loads the alias store from an explicit path.
    pub fn load_from(path: &Path) -> Result<Self, AliasError> {
        let metadata = match fs::symlink_metadata(path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => {
                return Err(AliasError::Io {
                    path: path.to_path_buf(),
                    error,
                });
            }
        };
        if !metadata.file_type().is_file() {
            return Err(AliasError::InvalidFile {
                path: path.to_path_buf(),
                reason: "alias store must be a regular file".to_owned(),
            });
        }
        let content = fs::read_to_string(path).map_err(|error| AliasError::Io {
            path: path.to_path_buf(),
            error,
        })?;
        Self::parse(&content).map_err(|reason| AliasError::InvalidFile {
            path: path.to_path_buf(),
            reason,
        })
    }

    /// Parses and validates alias file contents.
    pub fn parse(content: &str) -> Result<Self, String> {
        let document = content
            .parse::<DocumentMut>()
            .map_err(|error| format!("invalid TOML: {error}"))?;
        let root = document.as_table();
        for (key, _) in root.iter() {
            if key != "version" && key != "aliases" {
                return Err(format!("unknown top-level key {key:?}"));
            }
        }
        let version = root
            .get("version")
            .and_then(Item::as_integer)
            .ok_or_else(|| "missing integer version".to_owned())?;
        if version != ALIASES_VERSION {
            return Err(format!(
                "unsupported alias store version {version} (expected {ALIASES_VERSION})"
            ));
        }
        let Some(item) = root.get("aliases") else {
            return Ok(Self::default());
        };
        let mut entries = BTreeMap::new();
        match item {
            Item::Table(table) => {
                for (alias, item) in table.iter() {
                    let node_id = item
                        .as_value()
                        .and_then(|value| value.as_str())
                        .ok_or_else(|| format!("alias {alias:?} must map to a string node id"))?;
                    entries.insert(alias.to_owned(), node_id.to_owned());
                }
            }
            Item::Value(Value::InlineTable(table)) => {
                for (alias, value) in table.iter() {
                    let node_id = value
                        .as_str()
                        .ok_or_else(|| format!("alias {alias:?} must map to a string node id"))?;
                    entries.insert(alias.to_owned(), node_id.to_owned());
                }
            }
            _ => return Err("aliases must be a table".to_owned()),
        }
        validate_entries(entries)
    }

    /// Iterates over `(alias, node_id)` pairs sorted by alias.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.aliases
            .iter()
            .map(|(alias, node_id)| (alias.as_str(), node_id.as_str()))
    }

    /// Returns the node id bound to `alias`, if any.
    pub fn node_id_for_alias(&self, alias: &str) -> Option<&str> {
        self.iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(alias))
            .map(|(_, id)| id)
    }

    /// Returns the alias bound to `node_id`, if any.
    pub fn alias_for_node(&self, node_id: &str) -> Option<&str> {
        self.aliases
            .iter()
            .find(|(_, bound)| bound.as_str() == node_id)
            .map(|(alias, _)| alias.as_str())
    }

    /// Binds `alias` to `node_id`, replacing any previous alias of that node.
    ///
    /// Returns `Ok(false)` when the exact same mapping already exists. An
    /// alias already bound to another node is refused without changing the
    /// store.
    pub fn assign(&mut self, node_id: &str, alias: &str) -> Result<bool, AliasError> {
        validate_alias(alias).map_err(AliasError::InvalidAlias)?;
        if !is_full_node_id(node_id) {
            return Err(AliasError::InvalidAlias(
                "target must be a 64-character lowercase hex node id".to_owned(),
            ));
        }
        if let Some(existing) = self.node_id_for_alias(alias)
            && existing != node_id
        {
            return Err(AliasError::Conflict {
                alias: alias.to_owned(),
                node_id: existing.to_owned(),
            });
        }
        if self.alias_for_node(node_id) == Some(alias) {
            return Ok(false);
        }
        self.remove_for_node(node_id);
        self.aliases.insert(alias.to_owned(), node_id.to_owned());
        Ok(true)
    }

    /// Removes and returns the spelling of the alias assigned to this node.
    pub fn remove_for_node(&mut self, node_id: &str) -> Option<String> {
        let name = self.alias_for_node(node_id)?.to_owned();
        self.aliases.remove(&name);
        Some(name)
    }

    /// Atomically writes the store to the default path.
    pub fn save_default(&self) -> Result<(), AliasError> {
        self.save_to(&Self::default_path()?)
    }

    /// Atomically writes the store to `path`.
    ///
    /// The contents are written to a unique temporary file in the same
    /// directory, flushed, synced, and then renamed over the destination. On
    /// any failure the previous destination file is left unchanged.
    ///
    /// This only replaces the file in one atomic step; callers performing a
    /// read-modify-write from multiple processes must hold an [`AliasLock`]
    /// across the load, decision and save and act on the freshly loaded
    /// store.
    pub fn save_to(&self, path: &Path) -> Result<(), AliasError> {
        let Some(parent) = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
        else {
            return Err(AliasError::InvalidFile {
                path: path.to_path_buf(),
                reason: "alias store path must include a parent directory".to_owned(),
            });
        };
        if path.file_name().is_none() {
            return Err(AliasError::InvalidFile {
                path: path.to_path_buf(),
                reason: "alias store path must include a file name".to_owned(),
            });
        }
        ensure_directory(parent, DirectoryPolicy::NotGroupOrWorldWritable)
            .map_err(AliasError::Home)?;
        match fs::symlink_metadata(path) {
            Ok(metadata) if !metadata.file_type().is_file() => {
                return Err(AliasError::InvalidFile {
                    path: path.to_path_buf(),
                    reason: "alias store must be a regular file".to_owned(),
                });
            }
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(AliasError::Io {
                    path: path.to_path_buf(),
                    error,
                });
            }
        }

        let temp_path = next_temp_path(parent);
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(ALIASES_FILE_MODE);
        }
        let mut file = options.open(&temp_path).map_err(|error| AliasError::Io {
            path: path.to_path_buf(),
            error,
        })?;
        let rendered = self.render();
        let write_result = (|| -> io::Result<()> {
            file.write_all(rendered.as_bytes())?;
            file.flush()?;
            file.sync_all()
        })();
        drop(file);
        if let Err(error) = write_result {
            let _ = fs::remove_file(&temp_path);
            return Err(AliasError::Io {
                path: path.to_path_buf(),
                error,
            });
        }
        if let Err(error) = fs::rename(&temp_path, path) {
            let _ = fs::remove_file(&temp_path);
            return Err(AliasError::Io {
                path: path.to_path_buf(),
                error,
            });
        }
        sync_directory(parent);
        Ok(())
    }

    fn render(&self) -> String {
        let mut rendered = format!("version = {ALIASES_VERSION}\n\n[aliases]\n");
        for (alias, node_id) in &self.aliases {
            rendered.push_str(&format!("\"{alias}\" = \"{node_id}\"\n"));
        }
        rendered
    }
}

fn validate_entries(entries: BTreeMap<String, String>) -> Result<AliasStore, String> {
    let mut seen_nodes = BTreeSet::new();
    let mut seen_aliases = BTreeSet::new();
    for (alias, node_id) in &entries {
        validate_alias(alias)?;
        if !seen_aliases.insert(alias.to_ascii_lowercase()) {
            return Err(format!("duplicate alias ignoring case: {alias:?}"));
        }
        if !is_full_node_id(node_id) {
            return Err(format!(
                "alias {alias:?} does not map to a 64-character lowercase hex node id"
            ));
        }
        if !seen_nodes.insert(node_id) {
            return Err(format!("node {node_id} is assigned to more than one alias"));
        }
    }
    Ok(AliasStore { aliases: entries })
}

fn next_temp_path(parent: &Path) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(
        ".nexcab-aliases-{}-{}-{}.tmp",
        std::process::id(),
        nonce,
        counter
    ))
}

fn sync_directory(directory: &Path) {
    #[cfg(unix)]
    {
        if let Ok(handle) = fs::File::open(directory) {
            let _ = handle.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = directory;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn full(c: char) -> String {
        c.to_string().repeat(64)
    }

    #[cfg(unix)]
    fn error_waited(error: &AliasError) -> Duration {
        match error {
            AliasError::Busy { waited, .. } => *waited,
            _ => panic!("expected busy error"),
        }
    }

    #[test]
    fn aliases_follow_hostname_syntax_and_exclude_address_literals_and_node_ids() {
        for name in ["a", "3d-box", "gpu-01", "NAS.home", "deadbeef", "a--b"] {
            assert!(validate_alias(name).is_ok(), "{name}");
        }
        let label = "a".repeat(63);
        let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
        assert!(validate_alias(&longest).is_ok());
        assert!(validate_alias(&format!("{longest}x")).is_err());
        for name in [
            "",
            "bad alias",
            "bad/alias",
            "--edge",
            "-a",
            "a-",
            "nas_1.home",
            "a..b",
            ".nas",
            "nas.",
            "a.-b",
            "a-.b",
            "设备",
            "127.0.0.1",
            "::1",
            &full('a'),
            &"n".repeat(64),
        ] {
            assert!(validate_alias(name).is_err(), "{name}");
        }
    }

    #[test]
    fn alias_case_is_preserved_while_lookup_and_conflicts_ignore_case() {
        let mut store = AliasStore::default();
        assert_eq!(store.assign(&full('a'), "Nas.Home"), Ok(true));
        assert_eq!(
            store.node_id_for_alias("NAS.home"),
            Some(full('a').as_str())
        );
        assert_eq!(store.alias_for_node(&full('a')), Some("Nas.Home"));
        assert!(matches!(
            store.assign(&full('b'), "nas.home"),
            Err(AliasError::Conflict { .. })
        ));
        assert_eq!(store.assign(&full('a'), "nas.home"), Ok(true));
        let parsed = AliasStore::parse(&store.render()).expect("round trip");
        assert_eq!(parsed.alias_for_node(&full('a')), Some("nas.home"));
        assert_eq!(parsed.iter().count(), 1);
        assert_eq!(
            store.remove_for_node(&full('a')).as_deref(),
            Some("nas.home")
        );
        assert_eq!(store.node_id_for_alias("Nas.Home"), None);
    }

    #[test]
    fn rendered_store_round_trips_through_parse() {
        let mut store = AliasStore::default();
        assert_eq!(store.assign(&full('b'), "nas"), Ok(true));
        assert_eq!(store.assign(&full('a'), "ai"), Ok(true));
        let rendered = store.render();
        assert_eq!(
            rendered,
            format!(
                "version = 1\n\n[aliases]\n\"ai\" = \"{}\"\n\"nas\" = \"{}\"\n",
                full('a'),
                full('b')
            )
        );
        assert_eq!(AliasStore::parse(&rendered), Ok(store));
    }

    #[test]
    fn assign_replaces_the_previous_alias_of_the_same_node() {
        let mut store = AliasStore::default();
        store.assign(&full('a'), "ai").expect("assign");
        assert_eq!(store.assign(&full('a'), "gpu"), Ok(true));
        assert_eq!(store.node_id_for_alias("ai"), None);
        assert_eq!(store.node_id_for_alias("gpu"), Some(full('a').as_str()));
        assert_eq!(store.alias_for_node(&full('a')), Some("gpu"));
        assert_eq!(store.assign(&full('a'), "gpu"), Ok(false));
    }

    #[test]
    fn assign_refuses_an_alias_owned_by_another_node_without_changes() {
        let mut store = AliasStore::default();
        store.assign(&full('a'), "ai").expect("assign");
        let before = store.clone();
        assert_eq!(
            store.assign(&full('b'), "ai"),
            Err(AliasError::Conflict {
                alias: "ai".to_owned(),
                node_id: full('a'),
            })
        );
        assert_eq!(store, before);
    }

    #[test]
    fn parse_rejects_invalid_schema_and_invariants() {
        let contents: Vec<String> = vec![
            "aliases = 1\n".to_owned(),
            format!(
                "version = 1\n[aliases]\nNas = \"{}\"\nnas = \"{}\"\n",
                full('a'),
                full('b')
            ),
            format!("version = 1\n[aliases]\nnas_1 = \"{}\"\n", full('a')),
            format!(
                "version = 1\n\n[aliases]\n\"bad alias\" = \"{}\"\n",
                full('a')
            ),
            "version = 2\n\n[aliases]\n".to_owned(),
            "version = 1\n\n[aliases]\n\"ai\" = \"not-a-node-id\"\n".to_owned(),
            format!(
                "version = 1\n\n[aliases]\n\"ai\" = \"{a}\"\n\"nas\" = \"{a}\"\n",
                a = full('a')
            ),
            "version = 1\n\n[aliases]\n\"ai\" = 1\n".to_owned(),
            "version = 1\n\n[other]\n".to_owned(),
            format!("version = 1\n\n[[aliases]]\n\"ai\" = \"{}\"\n", full('a')),
        ];
        for content in contents {
            assert!(
                AliasStore::parse(&content).is_err(),
                "content should be rejected: {content}"
            );
        }
        assert_eq!(
            AliasStore::parse("version = 1\n\n[aliases]\n"),
            Ok(AliasStore::default())
        );
    }

    #[test]
    fn load_missing_file_is_empty_and_non_regular_file_is_rejected() {
        let temp = tempfile::tempdir().expect("tempdir");
        let missing = temp.path().join("aliases.toml");
        assert_eq!(AliasStore::load_from(&missing), Ok(AliasStore::default()));

        let directory = temp.path().join("as-dir");
        fs::create_dir(&directory).expect("create dir");
        assert!(matches!(
            AliasStore::load_from(&directory),
            Err(AliasError::InvalidFile { .. })
        ));

        #[cfg(unix)]
        {
            let target = temp.path().join("target.toml");
            fs::write(&target, "version = 1\n\n[aliases]\n").expect("target");
            let link = temp.path().join("link.toml");
            std::os::unix::fs::symlink(&target, &link).expect("symlink");
            assert!(matches!(
                AliasStore::load_from(&link),
                Err(AliasError::InvalidFile { .. })
            ));
        }
    }

    #[test]
    fn save_creates_private_file_and_round_trips() {
        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path().join("home");
        let path = home.join(ALIASES_FILE_NAME);
        let mut store = AliasStore::default();
        store.assign(&full('a'), "ai").expect("assign");
        store.save_to(&path).expect("save");
        assert_eq!(AliasStore::load_from(&path), Ok(store));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("metadata").permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
    }

    #[cfg(unix)]
    #[test]
    fn alias_lock_is_exclusive_and_recovers_after_holder_crash() {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::io::AsRawFd;

        // Phase 1: a second descriptor cannot take the lock while the guard is
        // held, and dropping the guard releases it.
        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path().join("home");
        let lock_path = home.join(ALIASES_LOCK_FILE_NAME);
        let guard =
            AliasLock::acquire_at_with_timeout(&lock_path, ALIAS_LOCK_WAIT).expect("acquire lock");
        let other = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("open lock file");
        let blocked = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_ne!(blocked, 0, "second open must not acquire the held lock");
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::EWOULDBLOCK)
        );
        drop(guard);
        let acquired = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(
            acquired,
            0,
            "lock must be free after the guard is dropped: {}",
            io::Error::last_os_error()
        );
        let released = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_UN) };
        assert_eq!(released, 0);
        drop(other);

        // Phase 2: a holding process killed abnormally releases the lock, so a
        // fresh lock succeeds instead of leaving a stale lock behind.
        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path().join("home");
        fs::create_dir(&home).expect("create home");
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).expect("chmod home");
        let lock_path = home.join(ALIASES_LOCK_FILE_NAME);
        let c_path = CString::new(lock_path.as_os_str().as_bytes()).expect("lock path");

        let mut pipe_fds = [0i32; 2];
        let pipe_result = unsafe { libc::pipe(pipe_fds.as_mut_ptr()) };
        assert_eq!(pipe_result, 0, "create ready pipe");
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork lock holder");
        if pid == 0 {
            // Child: close inherited descriptors (so copies of locks held by
            // other threads cannot survive), acquire the lock with its own
            // descriptor, announce readiness, then wait to be killed.
            for fd in 3..=1024 {
                if fd != pipe_fds[1] {
                    unsafe { libc::close(fd) };
                }
            }
            let fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_CREAT, 0o600) };
            if fd < 0 {
                unsafe { libc::_exit(2) };
            }
            if unsafe { libc::flock(fd, libc::LOCK_EX) } != 0 {
                unsafe { libc::_exit(3) };
            }
            let ready = b"1";
            if unsafe { libc::write(pipe_fds[1], ready.as_ptr().cast(), 1) } != 1 {
                unsafe { libc::_exit(4) };
            }
            loop {
                unsafe { libc::pause() };
            }
        }
        unsafe { libc::close(pipe_fds[1]) };
        let mut ready = 0u8;
        let read = unsafe { libc::read(pipe_fds[0], (&mut ready as *mut u8).cast(), 1) };
        unsafe { libc::close(pipe_fds[0]) };
        if read != 1 || ready != b'1' {
            let _ = unsafe { libc::kill(pid, libc::SIGKILL) };
            let mut status = 0i32;
            let _ = unsafe { libc::waitpid(pid, &mut status, 0) };
            panic!("child must report lock readiness (read={read}, byte={ready})");
        }

        let killed = unsafe { libc::kill(pid, libc::SIGKILL) };
        assert_eq!(killed, 0, "kill lock holder");
        let mut status = 0i32;
        let waited = unsafe { libc::waitpid(pid, &mut status, 0) };
        assert_eq!(waited, pid, "reap lock holder");
        assert!(
            libc::WIFSIGNALED(status) && libc::WTERMSIG(status) == libc::SIGKILL,
            "holder must exit abnormally"
        );

        let guard = AliasLock::acquire_at_with_timeout(&lock_path, ALIAS_LOCK_WAIT)
            .expect("recover lock after crash");
        drop(guard);
    }

    #[cfg(unix)]
    #[test]
    fn alias_lock_times_out_as_busy_and_keeps_the_held_lock() {
        use std::os::unix::io::AsRawFd;

        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path().join("home");
        let lock_path = home.join(ALIASES_LOCK_FILE_NAME);
        let guard =
            AliasLock::acquire_at_with_timeout(&lock_path, ALIAS_LOCK_WAIT).expect("acquire lock");
        let started = Instant::now();
        let error = AliasLock::acquire_at_with_timeout(&lock_path, Duration::from_millis(80))
            .expect_err("lock must time out while held");
        let elapsed = started.elapsed();
        assert_eq!(
            error,
            AliasError::Busy {
                path: lock_path.clone(),
                waited: error_waited(&error),
            }
        );
        assert!(elapsed >= Duration::from_millis(70), "elapsed {elapsed:?}");
        assert!(
            elapsed < Duration::from_secs(2),
            "bounded wait: {elapsed:?}"
        );
        let message = error.to_string();
        assert!(message.contains("alias lock is busy"), "{message}");
        assert!(message.contains("retry the command"), "{message}");

        // A timed-out attempt must not disturb the holder's lock.
        let other = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&lock_path)
            .expect("open lock file");
        let blocked = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_ne!(blocked, 0, "held lock must remain in place after timeout");
        drop(guard);
        let acquired = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
        assert_eq!(acquired, 0, "lock is free after the holder drops it");
        let _ = unsafe { libc::flock(other.as_raw_fd(), libc::LOCK_UN) };
    }

    #[cfg(unix)]
    #[test]
    fn alias_lock_system_errors_are_not_reported_as_busy() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path().join("home");
        fs::create_dir(&home).expect("create home");
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).expect("chmod home");
        let lock_path = home.join(ALIASES_LOCK_FILE_NAME);

        // A directory at the lock path is an invalid store, not contention.
        fs::create_dir(&lock_path).expect("create lock directory");
        let error = AliasLock::acquire_at_with_timeout(&lock_path, Duration::from_millis(80))
            .expect_err("directory lock path must fail");
        assert!(matches!(error, AliasError::InvalidFile { .. }), "{error:?}");
        assert!(!error.to_string().contains("busy"), "{error}");
        fs::remove_dir(&lock_path).expect("remove lock directory");

        // An unwritable home fails with an I/O error immediately, not busy.
        fs::set_permissions(&home, fs::Permissions::from_mode(0o500)).expect("restrict home");
        let started = Instant::now();
        let error = AliasLock::acquire_at_with_timeout(&lock_path, Duration::from_millis(500))
            .expect_err("unwritable home must fail");
        let elapsed = started.elapsed();
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).expect("restore home");
        assert!(matches!(error, AliasError::Io { .. }), "{error:?}");
        assert!(!error.to_string().contains("busy"), "{error}");
        assert!(
            elapsed < Duration::from_millis(400),
            "must not wait: {elapsed:?}"
        );
    }

    #[test]
    fn expired_waiter_does_not_retry_after_sleep_overshoots_the_deadline() {
        let clock = std::cell::Cell::new(0u64);
        let try_calls = std::cell::Cell::new(0u32);
        let sleep_calls = std::cell::Cell::new(0u32);
        let unlock_calls = std::cell::Cell::new(0u32);
        let result = lock_with_deadline(
            Duration::from_secs(2),
            || {
                try_calls.set(try_calls.get() + 1);
                if try_calls.get() == 1 {
                    Err(LockError::Busy)
                } else {
                    Ok(())
                }
            },
            |_| {
                sleep_calls.set(sleep_calls.get() + 1);
                // Simulates a process suspended across its wait bound.
                clock.set(2_300);
            },
            || unlock_calls.set(unlock_calls.get() + 1),
            || Duration::from_millis(clock.get()),
        );
        assert!(matches!(result, Err(LockError::Busy)));
        assert_eq!(try_calls.get(), 1, "must not retry after the deadline");
        assert_eq!(sleep_calls.get(), 1);
        assert_eq!(unlock_calls.get(), 0);
    }

    #[test]
    fn expired_retry_that_acquires_the_lock_releases_it_and_reports_busy() {
        let clock = std::cell::Cell::new(0u64);
        let try_calls = std::cell::Cell::new(0u32);
        let unlock_calls = std::cell::Cell::new(0u32);
        let result = lock_with_deadline(
            Duration::from_secs(2),
            || {
                try_calls.set(try_calls.get() + 1);
                if try_calls.get() == 1 {
                    clock.set(100);
                    Err(LockError::Busy)
                } else {
                    // Acquisition succeeds while the clock crosses the deadline
                    // between the pre-check and the successful lock call.
                    clock.set(2_600);
                    Ok(())
                }
            },
            |_| clock.set(1_900),
            || unlock_calls.set(unlock_calls.get() + 1),
            || Duration::from_millis(clock.get()),
        );
        assert!(matches!(result, Err(LockError::Busy)));
        assert_eq!(try_calls.get(), 2);
        assert_eq!(
            unlock_calls.get(),
            1,
            "an expired successful retry must release the lock"
        );
    }

    #[test]
    fn lock_within_the_deadline_is_acquired_normally() {
        let clock = std::cell::Cell::new(0u64);
        let try_calls = std::cell::Cell::new(0u32);
        let unlock_calls = std::cell::Cell::new(0u32);
        let result = lock_with_deadline(
            Duration::from_secs(2),
            || {
                try_calls.set(try_calls.get() + 1);
                if try_calls.get() == 1 {
                    Err(LockError::Busy)
                } else {
                    clock.set(30);
                    Ok(())
                }
            },
            |_| clock.set(10),
            || unlock_calls.set(unlock_calls.get() + 1),
            || Duration::from_millis(clock.get()),
        );
        assert!(result.is_ok());
        assert_eq!(try_calls.get(), 2);
        assert_eq!(unlock_calls.get(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn failed_write_keeps_the_previous_file_contents() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().expect("tempdir");
        let home = temp.path().join("home");
        let path = home.join(ALIASES_FILE_NAME);
        let mut store = AliasStore::default();
        store.assign(&full('a'), "old").expect("assign old");
        store.save_to(&path).expect("initial save");
        let before = fs::read(&path).expect("read initial");

        fs::set_permissions(&home, fs::Permissions::from_mode(0o500)).expect("restrict home");
        let mut updated = store.clone();
        updated.assign(&full('a'), "new").expect("assign new");
        let result = updated.save_to(&path);
        fs::set_permissions(&home, fs::Permissions::from_mode(0o700)).expect("restore home");

        assert!(matches!(result, Err(AliasError::Io { .. })));
        assert_eq!(fs::read(&path).expect("read after failure"), before);
        assert_eq!(AliasStore::load_from(&path), Ok(store));
        let leftovers: Vec<_> = fs::read_dir(&home)
            .expect("read home")
            .filter_map(|entry| entry.ok())
            .map(|entry| entry.file_name())
            .filter(|name| name != ALIASES_FILE_NAME)
            .collect();
        assert!(leftovers.is_empty(), "unexpected leftovers: {leftovers:?}");
    }
}
