//! Admission of clean offline databases and connections to an active WAL database.

use std::collections::HashMap;
use std::fmt;
use std::fs::OpenOptions;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, Weak};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, TransactionBehavior};

use super::StorageError;
use super::contract::{local_identity_node_id, validate_full_v1};
use super::fence::{self, configuration_error};
use super::migration::{APPLICATION_ID, FULL_V1_DDL, SCHEMA_VERSION};

const SQLITE_HEADER_LEN: usize = 100;
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";
const SIDECAR_SUFFIXES: [&str; 3] = ["-journal", "-wal", "-shm"];

/// Stable identity for one database file object.
///
/// On Unix this is the device and inode pair; on Windows the volume serial
/// number and file index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FileIdentity {
    volume: u64,
    index: u64,
}

#[cfg(not(windows))]
impl FileIdentity {
    fn from_metadata(metadata: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                volume: metadata.dev(),
                index: metadata.ino(),
            }
        }
        #[cfg(not(any(unix, windows)))]
        {
            use std::time::UNIX_EPOCH;
            let modified = metadata
                .modified()
                .ok()
                .and_then(|time| time.duration_since(UNIX_EPOCH).ok())
                .map(|duration| duration.as_nanos() as u64)
                .unwrap_or(0);
            Self {
                volume: metadata.len(),
                index: modified,
            }
        }
    }
}

/// Presence of the main database target after path-type and sidecar checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetState {
    /// The main database path does not exist and no sidecar exists.
    Missing,
    /// A regular main database file exists and no sidecar exists.
    Existing,
}

fn sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(suffix);
    PathBuf::from(name)
}

fn check_sidecars(path: &Path, orphan: bool) -> Result<(), StorageError> {
    for suffix in SIDECAR_SUFFIXES {
        let sidecar = sidecar_path(path, suffix);
        match std::fs::symlink_metadata(&sidecar) {
            Ok(_) => {
                return Err(if orphan {
                    StorageError::OrphanSidecar { path: sidecar }
                } else {
                    StorageError::SidecarPresent { path: sidecar }
                });
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(StorageError::Io(error)),
        }
    }
    Ok(())
}

fn metadata_identity(path: &Path) -> Result<(std::fs::Metadata, FileIdentity), StorageError> {
    let metadata = std::fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() {
        return Err(StorageError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    #[cfg(windows)]
    let identity = {
        let (volume, index) = nexcab_platform::paths::windows_acl::file_identity(path)?;
        FileIdentity { volume, index }
    };
    #[cfg(not(windows))]
    let identity = FileIdentity::from_metadata(&metadata);
    Ok((metadata, identity))
}

/// Performs the path-type and companion-file split for the database target.
pub fn inspect_target(path: &Path) -> Result<TargetState, StorageError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            if !metadata.file_type().is_file() {
                return Err(StorageError::NotRegularFile {
                    path: path.to_path_buf(),
                });
            }
            check_sidecars(path, false)?;
            Ok(TargetState::Existing)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            check_sidecars(path, true)?;
            Ok(TargetState::Missing)
        }
        Err(error) => Err(StorageError::Io(error)),
    }
}

fn read_header(path: &Path) -> Result<[u8; SQLITE_HEADER_LEN], StorageError> {
    let mut options = OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    let mut header = [0u8; SQLITE_HEADER_LEN];
    let mut filled = 0usize;
    while filled < SQLITE_HEADER_LEN {
        match file.read(&mut header[filled..])? {
            0 => break,
            count => filled += count,
        }
    }
    if filled == 0 {
        return Err(StorageError::EmptyDatabaseFile {
            path: path.to_path_buf(),
        });
    }
    if filled < SQLITE_HEADER_LEN || &header[..16] != SQLITE_MAGIC {
        return Err(StorageError::TruncatedOrNotSqlite {
            path: path.to_path_buf(),
        });
    }
    Ok(header)
}

fn validate_wal_header(path: &Path, header: &[u8; SQLITE_HEADER_LEN]) -> Result<(), StorageError> {
    let write_version = header[18];
    let read_version = header[19];
    if write_version != 2 || read_version != 2 {
        return Err(StorageError::UnsupportedJournalMode {
            path: path.to_path_buf(),
            write_version,
            read_version,
        });
    }
    Ok(())
}

fn validate_header_format(
    path: &Path,
    header: &[u8; SQLITE_HEADER_LEN],
) -> Result<(), StorageError> {
    let application_id = u32::from_be_bytes([header[68], header[69], header[70], header[71]]);
    let version = i32::from_be_bytes([header[60], header[61], header[62], header[63]]);
    validate_format(path, application_id, i64::from(version))
}

fn validate_format(path: &Path, application_id: u32, version: i64) -> Result<(), StorageError> {
    if application_id != APPLICATION_ID as u32 {
        return Err(StorageError::UnknownFormatMarker {
            path: path.to_path_buf(),
            found: application_id,
        });
    }
    if version > i64::from(SCHEMA_VERSION) {
        return Err(StorageError::UnsupportedSchemaVersion {
            found: u32::try_from(version).unwrap_or(u32::MAX),
            supported: SCHEMA_VERSION,
        });
    }
    if version != i64::from(SCHEMA_VERSION) {
        return Err(StorageError::InvalidSchemaVersion { value: version });
    }
    Ok(())
}

fn validate_sqlite_format(connection: &Connection, path: &Path) -> Result<(), StorageError> {
    let application_id: i32 =
        connection.query_row("PRAGMA main.application_id", [], |row| row.get(0))?;
    let version: i64 = connection.query_row("PRAGMA main.user_version", [], |row| row.get(0))?;
    validate_format(path, application_id as u32, version)
}

fn check_file_identity(path: &Path, expected: FileIdentity) -> Result<(), StorageError> {
    let (_, actual) = metadata_identity(path)?;
    if actual != expected {
        return Err(identity_mismatch(path));
    }
    Ok(())
}

fn identity_mismatch(path: &Path) -> StorageError {
    StorageError::FileIdentityMismatch {
        path: path.to_path_buf(),
    }
}

fn require_private(path: &Path) -> Result<(), StorageError> {
    nexcab_platform::paths::verify_private_file(path)
        .map_err(|_| configuration_error("the database and its companions must be private"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: geteuid reads the calling process identity and has no arguments.
        let uid = unsafe { libc::geteuid() };
        if std::fs::symlink_metadata(path)?.uid() != uid {
            return Err(configuration_error(
                "database file belongs to a different account",
            ));
        }
    }
    Ok(())
}

fn require_local_parent(path: &Path) -> Result<(), StorageError> {
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    super::volume::require_local(directory)?;
    Ok(())
}

fn open_sqlite(path: &Path, read_only: bool) -> Result<Connection, StorageError> {
    let access = if read_only {
        OpenFlags::SQLITE_OPEN_READ_ONLY
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    };
    Ok(Connection::open_with_flags(
        path,
        access
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE,
    )?)
}

fn configure_connection(connection: &Connection, read_only: bool) -> Result<(), StorageError> {
    connection.busy_timeout(Duration::ZERO)?;
    connection.pragma_update(None, "query_only", read_only)?;
    connection.pragma_update(None, "foreign_keys", true)?;
    if !read_only {
        connection.pragma_update(None, "synchronous", "FULL")?;
    }
    Ok(())
}

fn immutable_uri(path: &Path) -> Result<String, StorageError> {
    use std::fmt::Write as _;

    let absolute = std::path::absolute(path)?;
    #[cfg(unix)]
    let bytes = {
        use std::os::unix::ffi::OsStrExt;
        absolute.as_os_str().as_bytes()
    };
    #[cfg(not(unix))]
    let bytes = absolute
        .to_str()
        .ok_or_else(|| rusqlite::Error::InvalidPath(absolute.clone()))?
        .as_bytes();
    #[cfg(windows)]
    let bytes = bytes.strip_prefix(b"\\\\?\\").unwrap_or(bytes);

    let mut uri = String::from(if bytes.starts_with(b"/") {
        "file://"
    } else {
        "file:"
    });
    for &byte in bytes {
        let byte = if cfg!(windows) && byte == b'\\' {
            b'/'
        } else {
            byte
        };
        if byte.is_ascii_alphanumeric() || b"/-._~:".contains(&byte) {
            uri.push(char::from(byte));
        } else {
            write!(uri, "%{byte:02X}").expect("writing to String cannot fail");
        }
    }
    uri.push_str("?immutable=1");
    Ok(uri)
}

#[derive(Debug, PartialEq, Eq)]
struct DatabaseFiles {
    identity: FileIdentity,
    companions: [FileIdentity; 2],
    runtime: bool,
}

impl DatabaseFiles {
    fn inspect(path: &Path, identity: FileIdentity) -> Result<Self, StorageError> {
        Self::measure(path, identity, false).map(|(files, _)| files)
    }

    // Use metadata on Unix. Opening and closing a second raw descriptor for
    // the database could release process-scoped SQLite locks on its inode.
    fn measure(
        path: &Path,
        identity: FileIdentity,
        runtime: bool,
    ) -> Result<(Self, u64), StorageError> {
        let (main, actual) = metadata_identity(path)?;
        if actual != identity {
            return Err(identity_mismatch(path));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            // This is an lstat, not another open that could drop SQLite's locks.
            // A committed database may retain its original staging link.
            // SAFETY: geteuid has no arguments and reads the caller's effective UID.
            if runtime && (main.uid() != unsafe { libc::geteuid() } || main.mode() & 0o077 != 0) {
                return Err(configuration_error(
                    "the runtime database must remain private",
                ));
            }
            if main.mode() & 0o022 != 0 {
                return Err(configuration_error("database is group or world writable"));
            }
        }
        #[cfg(not(unix))]
        if runtime {
            require_private(path)?;
        }
        let journal = sidecar_path(path, "-journal");
        match std::fs::symlink_metadata(&journal) {
            Ok(_) => return Err(StorageError::SidecarPresent { path: journal }),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        #[cfg(not(unix))]
        let _ = main;
        let companion = |suffix| {
            let path = sidecar_path(path, suffix);
            let (metadata, companion) = metadata_identity(&path)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if metadata.uid() != main.uid()
                    || metadata.mode() & (if runtime { 0o077 } else { 0o022 }) != 0
                    || metadata.nlink() != 1
                {
                    return Err(StorageError::SidecarPresent { path });
                }
            }
            #[cfg(not(unix))]
            if runtime {
                require_private(&path)?;
            }
            if companion.volume != identity.volume || companion == identity {
                return Err(StorageError::SidecarPresent { path });
            }
            Ok((companion, metadata.len()))
        };
        let (wal, wal_bytes) = companion("-wal")?;
        let (shm, _) = companion("-shm")?;
        if wal == shm {
            return Err(StorageError::SidecarPresent {
                path: sidecar_path(path, "-shm"),
            });
        }
        Ok((
            Self {
                identity,
                companions: [wal, shm],
                runtime,
            },
            wal_bytes,
        ))
    }

    fn recheck(&self, path: &Path) -> Result<u64, StorageError> {
        let (current, wal_bytes) = Self::measure(path, self.identity, self.runtime)?;
        for (index, suffix) in ["-wal", "-shm"].into_iter().enumerate() {
            if current.companions[index] != self.companions[index] {
                return Err(StorageError::SidecarPresent {
                    path: sidecar_path(path, suffix),
                });
            }
        }
        Ok(wal_bytes)
    }
}

type Registry = HashMap<PathBuf, Weak<DatabaseFiles>>;

fn registry() -> Result<MutexGuard<'static, Registry>, StorageError> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY
        .get_or_init(|| Mutex::new(Registry::new()))
        .lock()
        .map_err(|_| configuration_error("database file registry is poisoned"))
}

fn registered_database(path: &Path) -> Result<Option<Arc<DatabaseFiles>>, StorageError> {
    let key = std::path::absolute(path)?;
    Ok(registry()?.get(&key).and_then(Weak::upgrade))
}

/// Keeps the runtime file registration available while the connection pool closes.
#[derive(Debug)]
pub struct DatabaseRegistration {
    path: PathBuf,
    files: Arc<DatabaseFiles>,
}

impl DatabaseRegistration {
    /// Require the same owner-only policy as the home before serving requests.
    pub(crate) fn private(&self) -> Result<(), StorageError> {
        for suffix in ["", "-wal", "-shm"] {
            require_private(&sidecar_path(&self.path, suffix))?;
        }
        Ok(())
    }

    /// Recheck the three admitted objects and report the observed WAL size.
    pub(crate) fn live(&self) -> Result<u64, StorageError> {
        self.files.recheck(&self.path)
    }

    /// Called after the final SQLite close and before releasing the instance lock.
    pub(crate) fn closed(&self) -> Result<(), StorageError> {
        check_file_identity(&self.path, self.files.identity)?;
        if self.files.runtime {
            require_private(&self.path)?;
        }
        check_sidecars(&self.path, false)
    }
}

/// Retains the already admitted writer's file registration for its runtime.
pub fn register_database_identity(
    path: &Path,
    identity: FileIdentity,
) -> Result<DatabaseRegistration, StorageError> {
    let files = active_database(path, &identity)?;
    Ok(DatabaseRegistration {
        path: std::path::absolute(path)?,
        files,
    })
}

fn active_database(
    path: &Path,
    expected: &FileIdentity,
) -> Result<Arc<DatabaseFiles>, StorageError> {
    let files = registered_database(path)?
        .ok_or_else(|| configuration_error("database does not have an admitted WAL writer"))?;
    if files.identity != *expected {
        return Err(identity_mismatch(path));
    }
    files.recheck(path)?;
    Ok(files)
}

fn retain_file_registration(
    connection: &mut Connection,
    files: &Arc<DatabaseFiles>,
) -> Result<(), StorageError> {
    // Standalone entry points return a bare Connection. Tie their file
    // registration to the SQLite handle without keeping a second OS handle.
    let files = Arc::clone(files);
    connection.commit_hook(Some(move || {
        let _ = &files;
        false
    }))?;
    Ok(())
}

fn reject_shared_writes(metadata: &std::fs::Metadata) -> Result<(), StorageError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.mode() & 0o022 != 0 {
            return Err(StorageError::Io(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "database file is group or world writable",
            )));
        }
    }
    #[cfg(not(unix))]
    let _ = metadata;
    Ok(())
}

fn open_offline(
    path: &Path,
    verify_format: bool,
) -> Result<(Connection, FileIdentity), StorageError> {
    // Reading the raw header via another Unix file descriptor is only safe
    // before SQLite connections to this inode have acquired process locks.
    let registrations = registry()?;
    if inspect_target(path)? == TargetState::Missing {
        return Err(StorageError::MissingDatabase {
            path: path.to_path_buf(),
        });
    }
    let (metadata, identity) = metadata_identity(path)?;
    // The maintenance reader has no later full-format preflight.
    if !verify_format {
        reject_shared_writes(&metadata)?;
    }
    if registrations
        .values()
        .filter_map(Weak::upgrade)
        .any(|files| files.identity == identity)
    {
        return Err(configuration_error(
            "database already has an active connection",
        ));
    }
    require_local_parent(path)?;
    let header = read_header(path)?;
    validate_wal_header(path, &header)?;
    if verify_format {
        validate_header_format(path, &header)?;
    }
    check_sidecars(path, false)?;
    check_file_identity(path, identity)?;

    let connection = Connection::open_with_flags(
        immutable_uri(path)?,
        OpenFlags::SQLITE_OPEN_READ_ONLY
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX
            | OpenFlags::SQLITE_OPEN_NOFOLLOW
            | OpenFlags::SQLITE_OPEN_PRIVATE_CACHE,
    )?;
    configure_connection(&connection, true)?;
    fence::verify_connection_mode(&connection, true)?;
    check_sidecars(path, false)?;
    check_file_identity(path, identity)?;
    Ok((connection, identity))
}

/// Opens a clean WAL database for read-only, offline maintenance.
///
/// The caller must hold the instance lock and establish that there are no
/// active connections. The caller validates the format being maintained.
pub fn open_offline_reader(path: &Path) -> Result<Connection, StorageError> {
    let (connection, _) = open_offline(path, false)?;
    Ok(connection)
}

/// Reads a bounded snapshot of another process's active WAL database.
///
/// Offline maintenance may call this only after attributing the instance
/// lock to its own managed service. Both companions must exist before SQLite
/// opens the file. The observation rechecks ownership and other file evidence
/// after the read transaction ends, within the same soft inspection deadline.
/// Keep it read-only and do not control or wait for the service in it.
pub fn inspect_managed_wal<T, E>(
    path: &Path,
    inspect: impl FnOnce(&Connection) -> rusqlite::Result<T>,
    observe: impl FnOnce(&T) -> Result<(), E>,
) -> Result<Result<T, E>, StorageError> {
    require_local_parent(path)?;
    let (_, identity) = metadata_identity(path)?;
    let files = DatabaseFiles::inspect(path, identity)?;
    let mut connection = open_sqlite(path, true)?;
    configure_connection(&connection, true)?;
    fence::verify_wal(&connection)?;
    fence::verify_connection_mode(&connection, true)?;
    files.recheck(path)?;
    // Maintenance reads never wait for a writer or span service control.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    connection.progress_handler(1000, Some(move || std::time::Instant::now() >= deadline))?;
    let version =
        |db: &Connection| db.pragma_query_value(None, "data_version", |row| row.get::<_, i64>(0));
    let before = version(&connection)?;
    let snapshot = connection.transaction()?;
    let result = inspect(&snapshot)?;
    snapshot.rollback()?;
    let timed_out = || configuration_error("managed database inspection timed out");
    if std::time::Instant::now() >= deadline {
        return Err(timed_out());
    }
    if let Err(error) = observe(&result) {
        return Ok(Err(error));
    }
    files.recheck(path)?;
    // Compare on the original connection after all external observations.
    let after = version(&connection)?;
    if std::time::Instant::now() >= deadline {
        return Err(timed_out());
    }
    if after != before {
        return Err(configuration_error(
            "managed database changed during inspection",
        ));
    }
    connection.close().map_err(|(_, error)| error)?;
    files.recheck(path)?;
    if std::time::Instant::now() >= deadline {
        return Err(timed_out());
    }
    Ok(Ok(result))
}

/// Opens a WAL reader for the admitted runtime file and its companion files.
pub(crate) fn open_reader(
    path: &Path,
    expected: &FileIdentity,
) -> Result<Connection, StorageError> {
    let files = active_database(path, expected)?;
    let mut connection = open_sqlite(path, true)?;
    files.recheck(path)?;
    configure_connection(&connection, true)?;
    fence::verify_wal(&connection)?;
    fence::verify_connection_mode(&connection, true)?;
    validate_sqlite_format(&connection, path)?;
    files.recheck(path)?;
    retain_file_registration(&mut connection, &files)?;
    Ok(connection)
}

fn check_integrity(connection: &Connection) -> Result<(), StorageError> {
    let mut statement = connection
        .prepare("PRAGMA integrity_check")
        .map_err(|error| StorageError::IntegrityCheckFailed {
            result: error.to_string(),
        })?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .and_then(|rows| rows.collect::<Result<Vec<_>, _>>())
        .map_err(|error| StorageError::IntegrityCheckFailed {
            result: error.to_string(),
        })?;
    if rows.len() == 1 && rows[0] == "ok" {
        Ok(())
    } else {
        Err(StorageError::IntegrityCheckFailed {
            result: rows.join("; "),
        })
    }
}

/// Validated offline preflight of an existing NexCab WAL database.
pub struct DatabasePreflight {
    path: PathBuf,
    identity: FileIdentity,
    schema_version: u32,
    node_id: String,
    runtime: bool,
}

impl fmt::Debug for DatabasePreflight {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DatabasePreflight")
            .field("path", &self.path)
            .field("schema_version", &self.schema_version)
            .finish_non_exhaustive()
    }
}

impl DatabasePreflight {
    /// Opens a clean database without creating or recovering companion files.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        let (connection, identity) = open_offline(path, true)?;
        validate_sqlite_format(&connection, path)?;
        check_integrity(&connection)?;
        validate_full_v1(&connection)?;
        let node_id = local_identity_node_id(&connection)?;
        let schema_version = schema_version(&connection)?;
        let preflight = Self {
            path: path.to_path_buf(),
            identity,
            schema_version,
            node_id,
            runtime: false,
        };
        preflight.recheck()?;
        Ok(preflight)
    }

    /// Validate the daemon's private file policy while the home is still read-only.
    pub(crate) fn for_runtime(path: &Path) -> Result<Self, StorageError> {
        let mut preflight = Self::open(path)?;
        preflight.runtime = true;
        preflight.recheck()?;
        Ok(preflight)
    }

    /// Returns the validated database file identity.
    pub fn file_identity(&self) -> FileIdentity {
        self.identity
    }

    /// Returns the validated schema version.
    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Returns the validated single `local_identity.node_id` value.
    pub fn local_node_id(&self) -> &str {
        &self.node_id
    }

    /// Returns the database path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Rechecks companion-file absence and file identity.
    pub fn recheck(&self) -> Result<(), StorageError> {
        check_sidecars(&self.path, false)?;
        let (metadata, identity) = metadata_identity(&self.path)?;
        if identity != self.identity {
            return Err(identity_mismatch(&self.path));
        }
        // Offline recognition has diagnostic priority over permissions.
        // Recheck permissions before a writer can create WAL companions.
        if self.runtime {
            require_private(&self.path)
        } else {
            reject_shared_writes(&metadata)
        }
    }

    /// Opens the runtime writer after the caller validates local ownership.
    ///
    /// The caller must continue to hold the instance lock throughout startup
    /// and keep it until the writer and read pool have closed.
    pub fn into_connection(self) -> Result<(Connection, u32, String), StorageError> {
        let mut registrations = registry()?;
        self.recheck()?;
        require_local_parent(&self.path)?;
        let mut connection = open_sqlite(&self.path, false)?;
        self.recheck()?;

        // Opening this dedicated writer starts the live WAL session. The
        // first schema access creates the ordinary companions when needed
        // without switching journal modes.
        configure_connection(&connection, false)?;
        fence::verify_write_preconditions(&connection)?;
        validate_sqlite_format(&connection, &self.path)?;
        if local_identity_node_id(&connection)? != self.node_id {
            return Err(identity_mismatch(&self.path));
        }
        // Publish runtime ownership together with the first writer under the
        // registry lock. Standalone component APIs must never join this pool.
        let (files, _) = DatabaseFiles::measure(&self.path, self.identity, self.runtime)?;
        let files = Arc::new(files);
        retain_file_registration(&mut connection, &files)?;
        registrations.retain(|_, files| files.strong_count() != 0);
        registrations.insert(std::path::absolute(&self.path)?, Arc::downgrade(&files));
        Ok((connection, self.schema_version, self.node_id))
    }
}

/// Performs offline preflight without opening a runtime writer.
pub fn preflight_database(path: &Path) -> Result<DatabasePreflight, StorageError> {
    DatabasePreflight::open(path)
}

/// Opens a dedicated connection for standalone use.
///
/// When the file is already open in this process, its companion objects must
/// match a live registration. Runtime roles use the scheduler's connection pool.
pub fn open_component_database(
    path: &Path,
    expected: Option<&FileIdentity>,
) -> Result<(Connection, u32), StorageError> {
    if let Some(files) = registered_database(path)? {
        if expected.is_some_and(|expected| files.identity != *expected) {
            return Err(identity_mismatch(path));
        }
        if files.runtime {
            return Err(configuration_error("the running daemon owns this database"));
        }
        files.recheck(path)?;
        let mut connection = open_sqlite(path, false)?;
        files.recheck(path)?;
        configure_connection(&connection, false)?;
        fence::verify_write_preconditions(&connection)?;
        validate_sqlite_format(&connection, path)?;
        check_integrity(&connection)?;
        validate_full_v1(&connection)?;
        files.recheck(path)?;
        retain_file_registration(&mut connection, &files)?;
        return Ok((connection, SCHEMA_VERSION));
    }
    if let Some(expected) = expected {
        check_file_identity(path, *expected)?;
    }
    let preflight = DatabasePreflight::open(path)?;
    if expected.is_some_and(|expected| preflight.file_identity() != *expected) {
        return Err(identity_mismatch(path));
    }
    let (connection, version, _) = preflight.into_connection()?;
    Ok((connection, version))
}

/// Validates file admission without opening an additional writer.
pub fn verify_component_database(
    path: &Path,
    expected: Option<&FileIdentity>,
) -> Result<(), StorageError> {
    if let Some(files) = registered_database(path)? {
        let expected = expected.unwrap_or(&files.identity);
        if files.runtime {
            active_database(path, expected)?;
            return Ok(());
        }
        let _connection = open_reader(path, expected)?;
    } else {
        let preflight = DatabasePreflight::open(path)?;
        if expected.is_some_and(|expected| preflight.file_identity() != *expected) {
            return Err(identity_mismatch(path));
        }
    }
    Ok(())
}

/// Opens a writer for standalone use through database preflight.
pub fn open_database(path: &Path) -> Result<(Connection, u32), StorageError> {
    open_component_database(path, None)
}

/// Creates a complete NexCab database in a new WAL file.
///
/// The target must not exist and no companion file may exist. The schema,
/// format marker, version, and single `local_identity` row are committed in one
/// transaction, then the contract and integrity checks run inside that
/// transaction before commit. The caller owns cleanup of the staging path on
/// failure.
pub fn create_database(path: &Path, node_id: &str) -> Result<(), StorageError> {
    if node_id.len() != 64
        || !node_id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(StorageError::IncompatibleSchema {
            table: "local_identity",
            reason: "node_id must be 64 lowercase hexadecimal characters".to_owned(),
        });
    }
    match inspect_target(path)? {
        TargetState::Missing => {}
        TargetState::Existing => {
            return Err(StorageError::Io(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "database target already exists",
            )));
        }
    }
    require_local_parent(path)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    drop(options.open(path)?);
    let mut connection = open_sqlite(path, false)?;
    configure_connection(&connection, false)?;
    let mode: String =
        connection.query_row("PRAGMA main.journal_mode = WAL", [], |row| row.get(0))?;
    if !mode.eq_ignore_ascii_case("wal") {
        return Err(configuration_error(
            "could not enable WAL for the staged database",
        ));
    }
    fence::verify_write_preconditions(&connection)?;
    {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction
            .execute_batch(FULL_V1_DDL)
            .map_err(|source| StorageError::MigrationFailed {
                version: SCHEMA_VERSION,
                name: "complete_schema",
                source,
            })?;
        transaction.execute_batch(&format!(
            "PRAGMA application_id = {APPLICATION_ID};\nPRAGMA user_version = {SCHEMA_VERSION};"
        ))?;
        transaction.execute(
            "INSERT INTO local_identity (node_id) VALUES (?1)",
            [node_id],
        )?;
        validate_full_v1(&transaction)?;
        check_integrity(&transaction)?;
        transaction.commit()?;
    }
    validate_sqlite_format(&connection, path)?;
    fence::verify_write_preconditions(&connection)?;
    connection.close().map_err(|(_, error)| error)?;
    check_sidecars(path, false)?;
    let header = read_header(path)?;
    validate_wal_header(path, &header)?;
    validate_header_format(path, &header)?;
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    file.sync_all()?;
    Ok(())
}

/// Reads the schema version stored in `PRAGMA user_version`.
pub fn schema_version(connection: &Connection) -> Result<u32, StorageError> {
    let value: i64 = connection.query_row("PRAGMA main.user_version", [], |row| row.get(0))?;
    u32::try_from(value).map_err(|_| StorageError::InvalidSchemaVersion { value })
}

/// Verifies the dedicated-connection preconditions required by migrations.
pub(super) fn verify_connection(connection: &Connection) -> Result<(), StorageError> {
    fence::verify_write_preconditions(connection)
}

#[cfg(test)]
mod tests {
    use std::fs;

    use rusqlite::MAIN_DB;

    use super::*;

    #[cfg(unix)]
    #[test]
    fn runtime_rechecks_owner_only_permissions_before_opening_a_writer() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state.sqlite");
        create_database(&path, &"a".repeat(64)).unwrap();
        let preflight = DatabasePreflight::for_runtime(&path).unwrap();
        let before = fs::read(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(preflight.recheck().is_err());
        assert!(preflight.into_connection().is_err());
        check_sidecars(&path, false).unwrap();
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[test]
    fn clean_wal_preflight_does_not_open_companion_files() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state #1 %23.sqlite");
        let node_id = "a".repeat(64);
        create_database(&path, &node_id).unwrap();
        let before = fs::read(&path).unwrap();

        let preflight = DatabasePreflight::open(&path).unwrap();
        assert_eq!(preflight.local_node_id(), node_id);
        assert_eq!(preflight.schema_version(), SCHEMA_VERSION);
        preflight.recheck().unwrap();
        let offline = open_offline_reader(&path).unwrap();
        assert!(offline.is_readonly(MAIN_DB).unwrap());
        assert_eq!(schema_version(&offline).unwrap(), SCHEMA_VERSION);

        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read_dir(root.path()).unwrap().count(), 1);
    }

    #[test]
    fn live_wal_reader_observes_commits_and_holds_its_snapshot() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state.sqlite");
        let node_id = "b".repeat(64);
        create_database(&path, &node_id).unwrap();
        let preflight = DatabasePreflight::open(&path).unwrap();
        let identity = preflight.file_identity();
        let (writer, _, _) = preflight.into_connection().unwrap();
        let registration = register_database_identity(&path, identity).unwrap();
        assert!(registration.closed().is_err());
        assert_eq!(
            registration.live().unwrap(),
            fs::metadata(sidecar_path(&path, "-wal")).unwrap().len()
        );
        let mut reader = open_reader(&path, &identity).unwrap();
        assert!(reader.is_readonly(MAIN_DB).unwrap());
        assert!(reader.execute_batch("DELETE FROM local_identity").is_err());
        let snapshot = reader.transaction().unwrap();
        let count = |connection: &Connection| {
            connection
                .query_row("SELECT count(*) FROM local_aliases", [], |row| {
                    row.get::<_, u32>(0)
                })
                .unwrap()
        };
        assert_eq!(count(&snapshot), 0);
        writer
            .execute(
                "INSERT INTO local_aliases (node_id, alias) VALUES (?1, 'other')",
                [node_id.as_str()],
            )
            .unwrap();
        assert_eq!(count(&snapshot), 0);
        let next = open_reader(&path, &identity).unwrap();
        assert_eq!(count(&next), 1);
        let (standalone, _) = open_database(&path).unwrap();
        assert_eq!(count(&standalone), 1);

        snapshot.rollback().unwrap();
        drop((next, standalone, reader, writer));
        registration.closed().unwrap();
        assert!(registration.live().is_err());
        check_sidecars(&path, false).unwrap();
    }

    #[test]
    fn offline_admission_preserves_unowned_companions_and_rejects_delete() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state.sqlite");
        let wal = sidecar_path(&path, "-wal");
        fs::write(&wal, b"unowned data").unwrap();
        assert!(matches!(
            DatabasePreflight::open(&path),
            Err(StorageError::OrphanSidecar { .. })
        ));
        assert_eq!(fs::read(&wal).unwrap(), b"unowned data");
        fs::remove_file(&wal).unwrap();

        let legacy = Connection::open(&path).unwrap();
        legacy
            .execute_batch("CREATE TABLE content (value)")
            .unwrap();
        legacy.close().unwrap();
        let before = fs::read(&path).unwrap();
        assert!(matches!(
            open_offline_reader(&path),
            Err(StorageError::UnsupportedJournalMode {
                write_version: 1,
                read_version: 1,
                ..
            })
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        fs::remove_file(&path).unwrap();

        create_database(&path, &"c".repeat(64)).unwrap();
        let before = fs::read(&path).unwrap();
        let shm = sidecar_path(&path, "-shm");
        fs::write(&wal, b"unowned data").unwrap();
        fs::write(&shm, b"unowned index").unwrap();
        assert!(matches!(
            open_database(&path),
            Err(StorageError::SidecarPresent { .. })
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read(wal).unwrap(), b"unowned data");
        assert_eq!(fs::read(shm).unwrap(), b"unowned index");
    }
}
