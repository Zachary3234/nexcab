//! Database path inspection, format recognition, preflight, and opening.
//!
//! Existing databases are opened with `SQLITE_OPEN_READ_WRITE` (never
//! `CREATE`) and immediately switched to `PRAGMA query_only = ON` for the
//! complete header, structure, statement, integrity, and connection checks.
//! Companion files are checked before opening, before the first statement, and
//! before switching the connection to writable mode. Component connections
//! verify the same file object identity as the main preflight.

use std::collections::HashMap;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use rusqlite::{Connection, OpenFlags, TransactionBehavior};

use super::StorageError;
use super::contract::{local_identity_node_id, validate_full_v1};
use super::fence::{self, TempPolicy};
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
    let mut file = File::open(path)?;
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

fn validate_header(path: &Path) -> Result<(), StorageError> {
    let header = read_header(path)?;
    let write_version = header[18];
    let read_version = header[19];
    if write_version != 1 || read_version != 1 {
        return Err(StorageError::UnsupportedJournalMode {
            path: path.to_path_buf(),
            write_version,
            read_version,
        });
    }
    let application_id = u32::from_be_bytes([header[68], header[69], header[70], header[71]]);
    if application_id != APPLICATION_ID as u32 {
        return Err(StorageError::UnknownFormatMarker {
            path: path.to_path_buf(),
            found: application_id,
        });
    }
    let user_version = i32::from_be_bytes([header[60], header[61], header[62], header[63]]) as i64;
    if user_version < 0 {
        return Err(StorageError::InvalidSchemaVersion {
            value: user_version,
        });
    }
    if user_version == 0 {
        return Err(StorageError::InvalidSchemaVersion { value: 0 });
    }
    if user_version > i64::from(SCHEMA_VERSION) {
        return Err(StorageError::UnsupportedSchemaVersion {
            found: u32::try_from(user_version).unwrap_or(u32::MAX),
            supported: SCHEMA_VERSION,
        });
    }
    if user_version != i64::from(SCHEMA_VERSION) {
        return Err(StorageError::InvalidSchemaVersion {
            value: user_version,
        });
    }
    Ok(())
}

fn check_file_identity(path: &Path, expected: FileIdentity) -> Result<(), StorageError> {
    let (_, actual) = metadata_identity(path)?;
    if actual != expected {
        return Err(StorageError::FileIdentityMismatch {
            path: path.to_path_buf(),
        });
    }
    Ok(())
}

fn key_for(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

fn registry() -> &'static Mutex<HashMap<PathBuf, FileIdentity>> {
    static REGISTRY: OnceLock<Mutex<HashMap<PathBuf, FileIdentity>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(HashMap::new()))
}

fn registered_identity(path: &Path) -> Option<FileIdentity> {
    registry()
        .lock()
        .ok()
        .and_then(|map| map.get(&key_for(path)).copied())
}

/// Registers the main preflight file identity for component connection
/// continuity checks until the returned guard is dropped.
pub struct DatabaseRegistration {
    key: PathBuf,
    identity: FileIdentity,
}

impl fmt::Debug for DatabaseRegistration {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DatabaseRegistration")
            .field("key", &self.key)
            .finish_non_exhaustive()
    }
}

/// Registers `identity` as the expected object for `path`.
pub fn register_database_identity(path: &Path, identity: FileIdentity) -> DatabaseRegistration {
    let key = key_for(path);
    if let Ok(mut map) = registry().lock() {
        map.insert(key.clone(), identity);
    }
    DatabaseRegistration { key, identity }
}

impl Drop for DatabaseRegistration {
    fn drop(&mut self) {
        if let Ok(mut map) = registry().lock()
            && map.get(&self.key) == Some(&self.identity)
        {
            map.remove(&self.key);
        }
    }
}

fn resolve_expected(
    path: &Path,
    explicit: Option<FileIdentity>,
) -> Result<Option<FileIdentity>, StorageError> {
    let registered = registered_identity(path);
    match (explicit, registered) {
        (Some(left), Some(right)) if left != right => Err(StorageError::FileIdentityMismatch {
            path: path.to_path_buf(),
        }),
        (Some(value), _) | (None, Some(value)) => Ok(Some(value)),
        (None, None) => Ok(None),
    }
}

fn configure_read_only_connection(
    path: &Path,
    connection: &Connection,
) -> Result<(), StorageError> {
    connection.execute_batch(
        "PRAGMA query_only = ON;\nPRAGMA foreign_keys = ON;\nPRAGMA synchronous = FULL;",
    )?;
    let query_only: i64 = connection.query_row("PRAGMA query_only", [], |row| row.get(0))?;
    if query_only != 1 {
        return Err(StorageError::ConnectionConfig {
            reason: "query_only could not be enabled".to_owned(),
        });
    }
    let foreign_keys: i64 = connection.query_row("PRAGMA foreign_keys", [], |row| row.get(0))?;
    if foreign_keys != 1 {
        return Err(StorageError::ConnectionConfig {
            reason: "foreign key enforcement could not be enabled".to_owned(),
        });
    }
    let synchronous: i64 = connection.query_row("PRAGMA synchronous", [], |row| row.get(0))?;
    if synchronous != 2 {
        return Err(StorageError::ConnectionConfig {
            reason: "synchronous could not be set to FULL".to_owned(),
        });
    }
    let journal_mode: String = connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    if !journal_mode.eq_ignore_ascii_case("delete") {
        return Err(StorageError::UnsupportedJournalMode {
            path: path.to_path_buf(),
            write_version: 2,
            read_version: 2,
        });
    }
    verify_read_only_preconditions(connection)
}

fn verify_read_only_preconditions(connection: &Connection) -> Result<(), StorageError> {
    if !connection.is_autocommit() {
        return Err(StorageError::ConnectionConfig {
            reason: "connection has an active transaction".to_owned(),
        });
    }
    let foreign_keys: i64 = connection.query_row("PRAGMA foreign_keys", [], |row| row.get(0))?;
    if foreign_keys != 1 {
        return Err(StorageError::ConnectionConfig {
            reason: "foreign key enforcement is disabled (PRAGMA foreign_keys must be 1)"
                .to_owned(),
        });
    }
    let query_only: i64 = connection.query_row("PRAGMA query_only", [], |row| row.get(0))?;
    if query_only != 1 {
        return Err(StorageError::ConnectionConfig {
            reason: "preflight connection must have query_only enabled".to_owned(),
        });
    }
    fence::verify_database_list(connection)?;
    fence::verify_temp_policy(connection, TempPolicy::Empty)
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

fn open_sqlite_read_write(path: &Path) -> Result<Connection, StorageError> {
    Connection::open_with_flags(
        path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(StorageError::Sqlite)
}

struct Inspected {
    connection: Connection,
    identity: FileIdentity,
    schema_version: u32,
    node_id: String,
}

fn inspect_and_open(
    path: &Path,
    expected: Option<FileIdentity>,
) -> Result<Inspected, StorageError> {
    match inspect_target(path)? {
        TargetState::Existing => {}
        TargetState::Missing => {
            return Err(StorageError::MissingDatabase {
                path: path.to_path_buf(),
            });
        }
    }
    validate_header(path)?;
    let (_, before) = metadata_identity(path)?;
    if let Some(expected) = expected
        && before != expected
    {
        return Err(StorageError::FileIdentityMismatch {
            path: path.to_path_buf(),
        });
    }
    check_sidecars(path, false)?;
    let connection = open_sqlite_read_write(path)?;
    configure_read_only_connection(path, &connection)?;
    // Companion files and the path object are rechecked before the first
    // query against the database.
    check_sidecars(path, false)?;
    check_file_identity(path, before)?;
    check_integrity(&connection)?;
    validate_full_v1(&connection)?;
    let node_id = local_identity_node_id(&connection)?;
    let version = schema_version(&connection)?;
    if version != SCHEMA_VERSION {
        return Err(StorageError::InvalidSchemaVersion {
            value: i64::from(version),
        });
    }
    check_sidecars(path, false)?;
    check_file_identity(path, before)?;
    Ok(Inspected {
        connection,
        identity: before,
        schema_version: version,
        node_id,
    })
}

fn make_writable(
    inspected: Inspected,
    path: &Path,
) -> Result<(Connection, u32, String), StorageError> {
    check_sidecars(path, false)?;
    check_file_identity(path, inspected.identity)?;
    inspected
        .connection
        .execute_batch("PRAGMA query_only = OFF;")?;
    fence::verify_write_preconditions(&inspected.connection, TempPolicy::Empty)?;
    check_sidecars(path, false)?;
    check_file_identity(path, inspected.identity)?;
    Ok((
        inspected.connection,
        inspected.schema_version,
        inspected.node_id,
    ))
}

/// Validated query-only preflight of an existing complete v1 database.
pub struct DatabasePreflight {
    connection: Option<Connection>,
    path: PathBuf,
    identity: FileIdentity,
    schema_version: u32,
    node_id: String,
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
    /// Opens and fully validates an existing complete v1 database.
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        let expected = resolve_expected(path, None)?;
        let inspected = inspect_and_open(path, expected)?;
        Ok(Self {
            connection: Some(inspected.connection),
            path: path.to_path_buf(),
            identity: inspected.identity,
            schema_version: inspected.schema_version,
            node_id: inspected.node_id,
        })
    }

    /// Returns the preflight file object identity.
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

    /// Rechecks companion absence and file object continuity.
    pub fn recheck(&self) -> Result<(), StorageError> {
        check_sidecars(&self.path, false)?;
        check_file_identity(&self.path, self.identity)
    }

    /// Turns the validated query-only connection into the writable connection
    /// after final sidecar and object checks.
    pub fn into_connection(mut self) -> Result<(Connection, u32, String), StorageError> {
        let connection = self
            .connection
            .take()
            .expect("preflight connection is present until consumed");
        let inspected = Inspected {
            connection,
            identity: self.identity,
            schema_version: self.schema_version,
            node_id: self.node_id.clone(),
        };
        make_writable(inspected, &self.path)
    }
}

/// Opens and fully validates an existing database (read/write, no CREATE).
pub fn preflight_database(path: &Path) -> Result<DatabasePreflight, StorageError> {
    DatabasePreflight::open(path)
}

/// Opens a component connection for an existing database after full read-only
/// validation, checking the expected file object identity and then switching
/// the same connection to writable mode.
pub fn open_component_database(
    path: &Path,
    expected: Option<&FileIdentity>,
) -> Result<(Connection, u32), StorageError> {
    let expected = resolve_expected(path, expected.copied())?;
    let inspected = inspect_and_open(path, expected)?;
    let (connection, version, _) = make_writable(inspected, path)?;
    Ok((connection, version))
}

/// Verifies that a component connection can be opened and attached without
/// keeping it open.
pub fn verify_component_database(
    path: &Path,
    expected: Option<&FileIdentity>,
) -> Result<(), StorageError> {
    let (_connection, _) = open_component_database(path, expected)?;
    Ok(())
}

/// Opens an existing database through full preflight and returns its writable
/// connection and schema version.
pub fn open_database(path: &Path) -> Result<(Connection, u32), StorageError> {
    open_component_database(path, None)
}

/// Opens the TCP mapping connection, creates the approved private TEMP fence
/// objects, and verifies their exact schema.
pub fn open_tcp_mapping_database(path: &Path) -> Result<(Connection, u32), StorageError> {
    let (connection, version) = open_component_database(path, None)?;
    fence::create_tcp_fence_objects(&connection)?;
    fence::verify_tcp_fence_schema(&connection)?;
    Ok((connection, version))
}

/// Creates a complete v1 database in a new file.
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
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    drop(options.open(path)?);
    let mut connection = open_sqlite_read_write(path)?;
    connection.execute_batch(
        "PRAGMA foreign_keys = ON;\nPRAGMA journal_mode = DELETE;\nPRAGMA synchronous = FULL;",
    )?;
    let foreign_keys: i64 = connection.query_row("PRAGMA foreign_keys", [], |row| row.get(0))?;
    if foreign_keys != 1 {
        return Err(StorageError::ConnectionConfig {
            reason: "foreign key enforcement could not be enabled".to_owned(),
        });
    }
    {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        transaction
            .execute_batch(FULL_V1_DDL)
            .map_err(|source| StorageError::MigrationFailed {
                version: SCHEMA_VERSION,
                name: "complete_v1",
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
    let application_id: i64 =
        connection.query_row("PRAGMA application_id", [], |row| row.get(0))?;
    let user_version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    let journal_mode: String = connection.query_row("PRAGMA journal_mode", [], |row| row.get(0))?;
    let synchronous: i64 = connection.query_row("PRAGMA synchronous", [], |row| row.get(0))?;
    if application_id != i64::from(APPLICATION_ID)
        || user_version != i64::from(SCHEMA_VERSION)
        || !journal_mode.eq_ignore_ascii_case("delete")
        || synchronous != 2
    {
        return Err(StorageError::ConnectionConfig {
            reason: "new database header or durability settings did not verify".to_owned(),
        });
    }
    drop(connection);
    let file = OpenOptions::new().read(true).write(true).open(path)?;
    file.sync_all()?;
    Ok(())
}

/// Reads the schema version stored in `PRAGMA user_version`.
pub fn schema_version(connection: &Connection) -> Result<u32, StorageError> {
    let value: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
    u32::try_from(value).map_err(|_| StorageError::InvalidSchemaVersion { value })
}

/// Verifies the dedicated-connection preconditions required by migrations.
pub(super) fn verify_connection(connection: &Connection) -> Result<(), StorageError> {
    fence::verify_write_preconditions(connection, TempPolicy::Empty)
}
