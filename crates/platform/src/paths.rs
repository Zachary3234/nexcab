//! Node home directory resolution and private directory layout.
//!
//! Resolution precedence follows the recorded decision: an explicit
//! `--home` style path wins over the `NEXCAB_HOME` environment variable, which
//! wins over the platform default (`~/.nexcab`).
//!
//! Directories created by this module use owner-only permissions (`0700`) on
//! Unix. Existing directories are validated with the same private-directory
//! policy as the administration endpoint: a managed directory must not
//! be a symlink or non-directory, and must not be writable by group or other;
//! the identity directory is stricter and must not be accessible by group or
//! other at all.
//!
//! On Windows the same policies are enforced with explicit protected DACLs:
//! managed directories are created with an explicit protected owner-only DACL
//! (`D:P(A;OICI;GA;;;<current user SID>)`) so children inherit owner-only
//! access, and existing managed directories and key files are validated by
//! inspecting their DACL. Only the current user SID, `NT AUTHORITY\SYSTEM`
//! and `BUILTIN\Administrators` may hold access on owner-only objects; any
//! other trustee, an unreadable or absent DACL, or an inspection failure
//! rejects the directory instead of trusting inherited profile rights. A
//! managed directory that already exists with wider permissions is rejected
//! rather than repaired, and parent directories supplied by the user are never
//! modified recursively.

use std::ffi::OsStr;
use std::fmt;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;
#[cfg(windows)]
use windows_sys::Win32::Storage::FileSystem::{
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

/// Environment variable overriding the platform default home directory.
pub const ENV_HOME_VAR: &str = "NEXCAB_HOME";
/// Default per-user home directory name under the user profile.
pub const HOME_DIR_NAME: &str = ".nexcab";
/// Static configuration file name inside the home directory.
pub const CONFIG_FILE_NAME: &str = "config.toml";
/// Subdirectory holding the node identity key.
pub const IDENTITY_DIR_NAME: &str = "identity";
/// Subdirectory holding local service definitions.
pub const SERVICES_DIR_NAME: &str = "services";
/// Subdirectory holding dynamic SQLite state.
pub const DATA_DIR_NAME: &str = "data";
/// Subdirectory holding daemon logs.
pub const LOGS_DIR_NAME: &str = "logs";
/// Subdirectory holding rebuildable cached data.
pub const CACHE_DIR_NAME: &str = "cache";
/// SQLite database file name inside the data directory.
pub const DATABASE_FILE_NAME: &str = "nexcab.sqlite";
/// Daemon log file name inside the logs directory.
pub const LOG_FILE_NAME: &str = "nexcabd.log";
/// Exclusive instance lock file name inside the data directory.
pub const LOCK_FILE_NAME: &str = "nexcab.lock";

#[cfg(unix)]
const CREATED_DIRECTORY_MODE: u32 = 0o700;
#[cfg(unix)]
const GROUP_OR_WORLD_WRITABLE_BITS: u32 = 0o022;
#[cfg(unix)]
const GROUP_OR_WORLD_ACCESS_BITS: u32 = 0o077;

/// Access policy enforced on an existing managed directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryPolicy {
    /// Group and other must not be able to write to the directory.
    NotGroupOrWorldWritable,
    /// Group and other must have no permission bits at all.
    OwnerOnly,
}

/// Errors while resolving or preparing the node home directory.
#[derive(Debug)]
pub enum HomeError {
    /// Neither an explicit path, the environment variable, nor a platform default is available.
    MissingHome,
    /// Filesystem operation failed.
    Io(io::Error),
    /// A managed directory has unsafe permissions.
    InsecureDirectory(PathBuf),
    /// A managed path exists but is not a real directory.
    NotADirectory(PathBuf),
}

impl fmt::Display for HomeError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingHome => write!(
                formatter,
                "home directory is not set (use --home, {ENV_HOME_VAR}, or a platform default)"
            ),
            Self::Io(error) => write!(formatter, "home directory I/O error: {error}"),
            Self::InsecureDirectory(path) => write!(
                formatter,
                "managed directory is not private: {}",
                path.display()
            ),
            Self::NotADirectory(path) => {
                write!(
                    formatter,
                    "managed path is not a directory: {}",
                    path.display()
                )
            }
        }
    }
}

impl std::error::Error for HomeError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for HomeError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Resolves the home directory path from an explicit value, the environment
/// variable value, and a platform default.
///
/// Empty values are ignored at each level. Returns [`HomeError::MissingHome`]
/// when all three are absent or empty.
pub fn resolve_home_path(
    explicit: Option<&Path>,
    environment: Option<&OsStr>,
    platform_default: Option<&Path>,
) -> Result<PathBuf, HomeError> {
    if let Some(path) = explicit.filter(|path| !path.as_os_str().is_empty()) {
        return Ok(path.to_path_buf());
    }
    if let Some(value) = environment.filter(|value| !value.is_empty()) {
        return Ok(PathBuf::from(value));
    }
    if let Some(path) = platform_default.filter(|path| !path.as_os_str().is_empty()) {
        return Ok(path.to_path_buf());
    }
    Err(HomeError::MissingHome)
}

/// Platform default home directory derived from the current user profile.
pub fn platform_default_home() -> Option<PathBuf> {
    #[cfg(unix)]
    let profile = std::env::var_os("HOME");
    #[cfg(windows)]
    let profile = std::env::var_os("USERPROFILE");
    #[cfg(not(any(unix, windows)))]
    let profile: Option<std::ffi::OsString> = None;
    profile
        .filter(|value| !value.is_empty())
        .map(|profile| PathBuf::from(profile).join(HOME_DIR_NAME))
}

/// Ensures a managed directory exists and follows the requested policy.
///
/// Missing directories are created with owner-only permissions on Unix. An
/// existing path must be a real directory (symlinks are rejected) and must
/// satisfy the policy.
pub fn ensure_directory(path: &Path, policy: DirectoryPolicy) -> Result<(), HomeError> {
    if path.as_os_str().is_empty() {
        return Err(HomeError::NotADirectory(path.to_path_buf()));
    }
    #[cfg(windows)]
    let _guards = windows_acl::ancestors(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => check_directory(path, &metadata, policy),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match create_private_directory(path) {
                Ok(()) => {}
                // A concurrent initializer may create the directory first.
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(HomeError::Io(error)),
            }
            let metadata = std::fs::symlink_metadata(path).map_err(HomeError::Io)?;
            check_directory(path, &metadata, policy)
        }
        Err(error) => Err(HomeError::Io(error)),
    }
}

/// Result of inspecting a managed directory without creating or modifying it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DirectoryState {
    /// The path does not exist.
    Missing,
    /// The path is an existing, policy-compliant real directory.
    Present,
}

/// Inspects a managed directory path read-only without creating it.
///
/// A symlink, non-directory path, or directory that violates `policy` is
/// rejected with the same error as [`ensure_directory`].
pub fn inspect_directory(
    path: &Path,
    policy: DirectoryPolicy,
) -> Result<DirectoryState, HomeError> {
    if path.as_os_str().is_empty() {
        return Err(HomeError::NotADirectory(path.to_path_buf()));
    }
    #[cfg(windows)]
    let _guards = windows_acl::ancestors(path)?;
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            check_directory(path, &metadata, policy)?;
            Ok(DirectoryState::Present)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(DirectoryState::Missing),
        Err(error) => Err(HomeError::Io(error)),
    }
}

fn check_directory(
    path: &Path,
    metadata: &std::fs::Metadata,
    policy: DirectoryPolicy,
) -> Result<(), HomeError> {
    if !metadata.file_type().is_dir() {
        return Err(HomeError::NotADirectory(path.to_path_buf()));
    }
    check_directory_permissions(path, metadata, policy)
}

#[cfg(unix)]
fn check_directory_permissions(
    path: &Path,
    metadata: &std::fs::Metadata,
    policy: DirectoryPolicy,
) -> Result<(), HomeError> {
    use std::os::unix::fs::PermissionsExt;

    let mode = metadata.permissions().mode();
    let forbidden = match policy {
        DirectoryPolicy::NotGroupOrWorldWritable => GROUP_OR_WORLD_WRITABLE_BITS,
        DirectoryPolicy::OwnerOnly => GROUP_OR_WORLD_ACCESS_BITS,
    };
    if mode & forbidden != 0 {
        return Err(HomeError::InsecureDirectory(path.to_path_buf()));
    }
    Ok(())
}

#[cfg(windows)]
fn check_directory_permissions(
    path: &Path,
    _metadata: &std::fs::Metadata,
    policy: DirectoryPolicy,
) -> Result<(), HomeError> {
    windows_acl::check_directory(path, policy)
}

#[cfg(not(any(unix, windows)))]
fn check_directory_permissions(
    _path: &Path,
    _metadata: &std::fs::Metadata,
    _policy: DirectoryPolicy,
) -> Result<(), HomeError> {
    Ok(())
}

/// Validates that an existing file is private to the current user.
///
/// Used for the identity key file and any other owner-only managed file. On
/// Unix the file must not grant any group or other permission bit; on Windows
/// the DACL must only allow the current user, `SYSTEM`, or `Administrators`.
pub fn verify_private_file(path: &Path) -> Result<(), HomeError> {
    let metadata = std::fs::symlink_metadata(path).map_err(HomeError::Io)?;
    if !metadata.file_type().is_file() {
        return Err(HomeError::NotADirectory(path.to_path_buf()));
    }
    check_file_permissions(path, &metadata)
}

#[cfg(unix)]
fn check_file_permissions(path: &Path, metadata: &std::fs::Metadata) -> Result<(), HomeError> {
    use std::os::unix::fs::PermissionsExt;

    let mode = metadata.permissions().mode();
    if mode & GROUP_OR_WORLD_ACCESS_BITS != 0 {
        return Err(HomeError::InsecureDirectory(path.to_path_buf()));
    }
    Ok(())
}

#[cfg(windows)]
fn check_file_permissions(path: &Path, _metadata: &std::fs::Metadata) -> Result<(), HomeError> {
    windows_acl::check_file(path)
}

#[cfg(not(any(unix, windows)))]
fn check_file_permissions(_path: &Path, _metadata: &std::fs::Metadata) -> Result<(), HomeError> {
    Ok(())
}

fn create_private_directory(path: &Path) -> Result<(), io::Error> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(CREATED_DIRECTORY_MODE)
            .create(path)?;
        // Enforce the mode explicitly after creation regardless of the process umask.
        std::fs::set_permissions(
            path,
            std::fs::Permissions::from_mode(CREATED_DIRECTORY_MODE),
        )
    }
    #[cfg(windows)]
    {
        windows_acl::create_directory(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        std::fs::create_dir_all(path)
    }
}

/// Resolved node home directory and its fixed layout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HomeLayout {
    root: PathBuf,
}

impl HomeLayout {
    /// Resolves the layout from an explicit path, `NEXCAB_HOME`, or the platform default.
    pub fn resolve(explicit: Option<&Path>) -> Result<Self, HomeError> {
        let environment = std::env::var_os(ENV_HOME_VAR);
        let default = platform_default_home();
        let root = resolve_home_path(explicit, environment.as_deref(), default.as_deref())?;
        Ok(Self { root })
    }

    /// Builds a layout from a known existing or future root path.
    pub fn from_root(root: impl Into<PathBuf>) -> Result<Self, HomeError> {
        let root = root.into();
        if root.as_os_str().is_empty() {
            return Err(HomeError::MissingHome);
        }
        Ok(Self { root })
    }

    /// Root directory of the node home.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Static configuration file path.
    pub fn config_path(&self) -> PathBuf {
        self.root.join(CONFIG_FILE_NAME)
    }

    /// Identity key directory.
    pub fn identity_dir(&self) -> PathBuf {
        self.root.join(IDENTITY_DIR_NAME)
    }

    /// Local service definition directory.
    pub fn services_dir(&self) -> PathBuf {
        self.root.join(SERVICES_DIR_NAME)
    }

    /// Dynamic state directory.
    pub fn data_dir(&self) -> PathBuf {
        self.root.join(DATA_DIR_NAME)
    }

    /// Log directory.
    pub fn logs_dir(&self) -> PathBuf {
        self.root.join(LOGS_DIR_NAME)
    }

    /// Rebuildable cache directory.
    pub fn cache_dir(&self) -> PathBuf {
        self.root.join(CACHE_DIR_NAME)
    }

    /// SQLite database path.
    pub fn database_path(&self) -> PathBuf {
        self.data_dir().join(DATABASE_FILE_NAME)
    }

    /// Daemon log file path.
    pub fn log_path(&self) -> PathBuf {
        self.logs_dir().join(LOG_FILE_NAME)
    }

    /// Exclusive daemon instance lock file path.
    pub fn lock_path(&self) -> PathBuf {
        self.data_dir().join(LOCK_FILE_NAME)
    }

    /// Creates or validates only the minimal private directories required
    /// before acquiring the instance lock (`root` and `data`).
    pub fn ensure_minimal_directories(&self) -> Result<(), HomeError> {
        ensure_directory(&self.root, DirectoryPolicy::NotGroupOrWorldWritable)?;
        ensure_directory(&self.data_dir(), DirectoryPolicy::NotGroupOrWorldWritable)?;
        Ok(())
    }

    /// Creates or validates the complete directory layout.
    ///
    /// The identity directory enforces the stricter owner-only policy; the
    /// remaining directories reject group or world writable permissions.
    pub fn prepare(&self) -> Result<(), HomeError> {
        ensure_directory(&self.root, DirectoryPolicy::NotGroupOrWorldWritable)?;
        ensure_directory(&self.identity_dir(), DirectoryPolicy::OwnerOnly)?;
        ensure_directory(
            &self.services_dir(),
            DirectoryPolicy::NotGroupOrWorldWritable,
        )?;
        ensure_directory(&self.data_dir(), DirectoryPolicy::NotGroupOrWorldWritable)?;
        ensure_directory(&self.logs_dir(), DirectoryPolicy::NotGroupOrWorldWritable)?;
        ensure_directory(&self.cache_dir(), DirectoryPolicy::NotGroupOrWorldWritable)?;
        Ok(())
    }
}

/// Failures while acquiring the exclusive daemon instance lock.
#[derive(Debug)]
pub enum LockError {
    /// Another process holds the lock.
    Busy(PathBuf),
    /// The lock path exists but is not a regular file.
    NotAFile(PathBuf),
    /// The lock file has unsafe permissions.
    Insecure(PathBuf),
    /// Filesystem operation failed.
    Io(io::Error),
}

impl fmt::Display for LockError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Busy(path) => write!(
                formatter,
                "instance lock is already held: {}",
                path.display()
            ),
            Self::NotAFile(path) => write!(
                formatter,
                "instance lock path is not a regular file: {}",
                path.display()
            ),
            Self::Insecure(path) => write!(
                formatter,
                "instance lock file is not private: {}",
                path.display()
            ),
            Self::Io(error) => write!(formatter, "instance lock I/O error: {error}"),
        }
    }
}

impl std::error::Error for LockError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for LockError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// Exclusive OS-level lock for one NexCab home instance.
///
/// The lock is an advisory whole-file lock held for the lifetime of this value.
/// The lock file is created owner-only when missing and is intentionally never
/// removed on drop so a leftover empty lock file can be re-locked safely.
#[derive(Debug)]
pub struct InstanceLock {
    file: File,
    path: PathBuf,
}

impl InstanceLock {
    /// Creates or opens `path` (owner-only) and acquires an exclusive
    /// non-blocking lock. Failure to acquire returns quickly with
    /// [`LockError::Busy`].
    pub fn acquire(path: &Path) -> Result<Self, LockError> {
        if path.as_os_str().is_empty() {
            return Err(LockError::NotAFile(path.to_path_buf()));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            use std::os::unix::io::AsRawFd;

            let existing = match std::fs::symlink_metadata(path) {
                Ok(metadata) => {
                    if !metadata.file_type().is_file() {
                        return Err(LockError::NotAFile(path.to_path_buf()));
                    }
                    verify_private_file(path)
                        .map_err(|_| LockError::Insecure(path.to_path_buf()))?;
                    true
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => false,
                Err(error) => return Err(LockError::Io(error)),
            };
            let mut options = OpenOptions::new();
            options
                .read(true)
                .write(true)
                .create(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW);
            let file = options.open(path).map_err(LockError::Io)?;
            if !existing {
                let _ = file.set_permissions(std::fs::Permissions::from_mode(0o600));
            }
            let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if result != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(libc::EWOULDBLOCK)
                    || error.raw_os_error() == Some(libc::EAGAIN)
                {
                    return Err(LockError::Busy(path.to_path_buf()));
                }
                return Err(LockError::Io(error));
            }
            verify_private_file(path).map_err(|_| LockError::Insecure(path.to_path_buf()))?;
            Ok(Self {
                file,
                path: path.to_path_buf(),
            })
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{
                LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx,
            };
            use windows_sys::Win32::System::IO::OVERLAPPED;

            let file = match windows_acl::create_lock(path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    let metadata = std::fs::symlink_metadata(path).map_err(LockError::Io)?;
                    if !metadata.file_type().is_file() {
                        return Err(LockError::NotAFile(path.to_path_buf()));
                    }
                    verify_private_file(path)
                        .map_err(|_| LockError::Insecure(path.to_path_buf()))?;
                    let mut options = OpenOptions::new();
                    options
                        .read(true)
                        .write(true)
                        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
                    options.open(path).map_err(LockError::Io)?
                }
                Err(error) => return Err(LockError::Io(error)),
            };
            let mut overlapped: OVERLAPPED = unsafe { std::mem::zeroed() };
            let locked = unsafe {
                LockFileEx(
                    file.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE,
                    LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                    0,
                    u32::MAX,
                    u32::MAX,
                    &mut overlapped,
                )
            };
            if locked == 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() == Some(33) {
                    return Err(LockError::Busy(path.to_path_buf()));
                }
                return Err(LockError::Io(error));
            }
            Ok(Self {
                file,
                path: path.to_path_buf(),
            })
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = path;
            Err(LockError::Io(io::Error::new(
                io::ErrorKind::Unsupported,
                "instance lock is not supported on this platform",
            )))
        }
    }

    /// Returns the lock file path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Explicitly releases the lock by closing the underlying handle.
    pub fn release(self) {
        drop(self.file);
    }
}

#[cfg(windows)]
pub mod windows_acl {
    //! Explicit protected-DACL creation and verification for managed paths.

    use std::ffi::c_void;
    use std::io;
    use std::os::windows::ffi::OsStrExt;
    use std::path::Path;
    use std::ptr;

    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, GENERIC_ALL, GENERIC_WRITE, HANDLE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
    };
    use windows_sys::Win32::Security::{
        ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, GetAce, GetTokenInformation,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        CreateDirectoryW, DELETE, FILE_APPEND_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA,
        FILE_WRITE_EA, WRITE_DAC, WRITE_OWNER,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

    use super::{DirectoryPolicy, HomeError};

    /// ACE type value for an `ACCESS_ALLOWED_ACE` entry.
    const ACCESS_ALLOWED_ACE_TYPE: u32 = 0;
    /// `MAXIMUM_ALLOWED` access right (0x02000000).
    const MAXIMUM_ALLOWED: u32 = 0x0200_0000;

    /// File access bits that modify or take over an object.
    const WRITE_MASK: u32 = GENERIC_ALL
        | GENERIC_WRITE
        | MAXIMUM_ALLOWED
        | FILE_WRITE_DATA
        | FILE_APPEND_DATA
        | FILE_WRITE_EA
        | FILE_WRITE_ATTRIBUTES
        | DELETE
        | WRITE_DAC
        | WRITE_OWNER;

    /// Principals always trusted for owner-only objects.
    const TRUSTED_SYSTEM_SIDS: [&str; 2] = ["S-1-5-18", "S-1-5-32-544"];

    struct SecurityDescriptor(PSECURITY_DESCRIPTOR);

    impl SecurityDescriptor {
        fn from_sddl(sddl: &[u16]) -> io::Result<Self> {
            let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
            let converted = unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.as_ptr(),
                    SDDL_REVISION_1,
                    &mut descriptor,
                    ptr::null_mut(),
                )
            };
            if converted == 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(Self(descriptor))
        }
    }

    impl Drop for SecurityDescriptor {
        fn drop(&mut self) {
            unsafe {
                LocalFree(self.0);
            }
        }
    }

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn wide_path(path: &Path) -> Vec<u16> {
        path.as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    fn current_user_sid_string() -> io::Result<String> {
        token_sid(TokenUser)
    }
    fn token_sid(
        kind: windows_sys::Win32::Security::TOKEN_INFORMATION_CLASS,
    ) -> io::Result<String> {
        use windows_sys::Win32::Security::{TOKEN_OWNER, TokenOwner};
        let mut token: HANDLE = ptr::null_mut();
        let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
        if opened == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = OwnedHandle(token);

        let mut needed: u32 = 0;
        unsafe { GetTokenInformation(token.0, kind, ptr::null_mut(), 0, &mut needed) };
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
        let mut buffer = vec![0usize; words];
        let filled = unsafe {
            GetTokenInformation(
                token.0,
                kind,
                buffer.as_mut_ptr().cast(),
                needed,
                &mut needed,
            )
        };
        if filled == 0 {
            return Err(io::Error::last_os_error());
        }
        if kind == TokenOwner {
            let owner = unsafe { &*buffer.as_ptr().cast::<TOKEN_OWNER>() };
            return sid_to_string(owner.Owner);
        }
        let token_user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
        sid_to_string(token_user.User.Sid)
    }

    fn sid_to_string(sid: PSID) -> io::Result<String> {
        let mut raw: *mut u16 = ptr::null_mut();
        let converted = unsafe { ConvertSidToStringSidW(sid, &mut raw) };
        if converted == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut length = 0usize;
        unsafe {
            while *raw.add(length) != 0 {
                length += 1;
            }
        }
        let text = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(raw, length) });
        unsafe {
            LocalFree(raw.cast());
        }
        Ok(text)
    }

    /// Creates the final managed directory with a protected owner-only DACL
    /// that is inheritable by child containers and objects. Missing parents are
    /// created with default inherited permissions and are never re-permissioned.
    pub(super) fn create_directory(path: &Path) -> io::Result<()> {
        let sid = current_user_sid_string()?;
        let sddl = wide(&format!("O:{sid}D:P(A;OICI;GA;;;{sid})"));
        let descriptor = SecurityDescriptor::from_sddl(&sddl)?;
        let attributes = SECURITY_ATTRIBUTES {
            nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>())
                .expect("SECURITY_ATTRIBUTES size fits in u32"),
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let name = wide_path(path);
        let created = unsafe { CreateDirectoryW(name.as_ptr(), &attributes) };
        if created == 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(ERROR_ALREADY_EXISTS as i32) {
                return Err(io::Error::from(io::ErrorKind::AlreadyExists));
            }
            return Err(error);
        }
        Ok(())
    }

    pub(super) fn check_directory(path: &Path, policy: DirectoryPolicy) -> Result<(), HomeError> {
        check_object(path, policy)
    }

    pub(super) fn check_file(path: &Path) -> Result<(), HomeError> {
        check_object(path, DirectoryPolicy::OwnerOnly)
    }

    use std::fs::{File, OpenOptions};
    use std::os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    };
    use windows_sys::Win32::Security::OWNER_SECURITY_INFORMATION;
    use windows_sys::Win32::Storage::FileSystem::*;

    fn invalid() -> io::Error {
        io::Error::new(io::ErrorKind::PermissionDenied, "untrusted managed object")
    }
    fn open(path: &Path, dir: bool) -> io::Result<File> {
        let mut opts = OpenOptions::new();
        opts.share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
        if dir {
            opts.access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES);
        } else {
            opts.read(true);
        }
        opts.open(path)
    }
    fn handle_info(file: &File) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        // SAFETY: the borrowed file keeps the handle live and info is writable.
        if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(invalid());
        }
        Ok(info)
    }

    /// Return the volume and full file index without following a final reparse point.
    pub fn file_identity(path: &Path) -> io::Result<(u64, u64)> {
        opened_file_identity(&open(path, false)?)
    }

    /// Return the volume and index of a file whose handle the caller owns.
    pub fn opened_file_identity(file: &File) -> io::Result<(u64, u64)> {
        let info = handle_info(file)?;
        if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 {
            return Err(invalid());
        }
        let index = (u64::from(info.nFileIndexHigh) << 32) | u64::from(info.nFileIndexLow);
        Ok((u64::from(info.dwVolumeSerialNumber), index))
    }

    #[cfg(test)]
    #[test]
    fn file_identity_tracks_the_object_across_renames() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("database");
        let moved = root.path().join("moved");
        std::fs::write(&path, b"same").unwrap();
        let before = file_identity(&path).unwrap();
        std::fs::rename(&path, &moved).unwrap();
        std::fs::write(&path, b"same").unwrap();
        assert_eq!(file_identity(&moved).unwrap(), before);
        assert_ne!(file_identity(&path).unwrap(), before);
        assert!(file_identity(root.path()).is_err());
    }

    pub fn ancestors(path: &Path) -> Result<Vec<File>, HomeError> {
        let abs = std::path::absolute(path).map_err(HomeError::Io)?;
        let mut parts = abs.ancestors().skip(1).collect::<Vec<_>>();
        parts.reverse();
        let err = || HomeError::InsecureDirectory(path.to_owned());
        let root = parts.first().ok_or_else(err)?;
        if !matches!(root.components().next(),Some(std::path::Component::Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)|std::path::Prefix::VerbatimDisk(_)))
            || unsafe { GetDriveTypeW(wide_path(root).as_ptr()) } != 3
        {
            return Err(err());
        }
        parts
            .into_iter()
            .map(|p| {
                let f = open(p, true).map_err(HomeError::Io)?;
                verify(&f, None, true, false)
                    .map_err(|_| HomeError::InsecureDirectory(p.to_owned()))?;
                Ok(f)
            })
            .collect()
    }
    pub fn pin(path: &Path, policy: DirectoryPolicy) -> io::Result<File> {
        let f = open(path, true)?;
        verify(&f, Some(policy), true, false)?;
        Ok(f)
    }
    fn check_object(path: &Path, policy: DirectoryPolicy) -> Result<(), HomeError> {
        let dir = std::fs::symlink_metadata(path)
            .map_err(HomeError::Io)?
            .is_dir();
        open(path, dir)
            .and_then(|f| verify(&f, Some(policy), dir, false))
            .map(|_| ())
            .map_err(|_| HomeError::InsecureDirectory(path.to_owned()))
    }
    pub fn existing(path: &Path) -> io::Result<File> {
        open(path, false)
    }
    pub fn verify_key(file: &File, new: bool) -> io::Result<(u32, u32, u32)> {
        verify(file, Some(DirectoryPolicy::OwnerOnly), false, new)
    }
    fn verify(
        file: &File,
        policy: Option<DirectoryPolicy>,
        dir: bool,
        new: bool,
    ) -> io::Result<(u32, u32, u32)> {
        let info = handle_info(file)?;
        if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != dir
            || (!dir && info.nNumberOfLinks != 1)
        {
            return Err(invalid());
        }
        let owner_sid = current_user_sid_string()?;
        let mut owner = ptr::null_mut();
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let status = unsafe {
            GetSecurityInfo(
                file.as_raw_handle(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
                &mut owner,
                ptr::null_mut(),
                &mut dacl,
                ptr::null_mut(),
                &mut descriptor,
            )
        };
        if status != 0 || dacl.is_null() {
            if !descriptor.is_null() {
                unsafe {
                    LocalFree(descriptor);
                }
            }
            return Err(invalid());
        }
        let _sd = SecurityDescriptor(descriptor);
        if owner.is_null() {
            return Err(invalid());
        }
        let actual = sid_to_string(owner)?;
        // Old elevated installations used the token default owner (Administrators).
        // Never accept another account or this exception on new key creation.
        let legacy = !new
            && actual == "S-1-5-32-544"
            && actual == token_sid(windows_sys::Win32::Security::TokenOwner)?;
        if actual != owner_sid
            && !legacy
            && (policy == Some(DirectoryPolicy::OwnerOnly)
                || !(TRUSTED_SYSTEM_SIDS.contains(&actual.as_str())
                    || actual == "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"))
        {
            return Err(invalid());
        }
        if !verify_dacl(&owner_sid, dacl, policy, new) {
            return Err(invalid());
        }
        Ok((
            info.dwVolumeSerialNumber,
            info.nFileIndexHigh,
            info.nFileIndexLow,
        ))
    }
    fn verify_dacl(
        owner_sid: &str,
        dacl: *const ACL,
        policy: Option<DirectoryPolicy>,
        new: bool,
    ) -> bool {
        let mut own = false;
        let ace_count = unsafe { (*dacl).AceCount };
        if ace_count == 0 || (new && ace_count != 1) {
            return false;
        }
        for index in 0..u32::from(ace_count) {
            let mut ace_pointer: *mut c_void = ptr::null_mut();
            if unsafe { GetAce(dacl, index, &mut ace_pointer) } == 0 {
                return false;
            }
            let header =
                unsafe { &*(ace_pointer as *const windows_sys::Win32::Security::ACE_HEADER) };
            if header.AceType > 1 {
                return false;
            }
            if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE || header.AceFlags & 8 != 0 {
                continue;
            }
            let ace = unsafe { &*(ace_pointer as *const ACCESS_ALLOWED_ACE) };
            let sid = ptr::addr_of!(ace.SidStart).cast::<c_void>() as PSID;
            let Ok(trustee) = sid_to_string(sid) else {
                return false;
            };
            if trustee.eq_ignore_ascii_case(owner_sid) {
                own |= ace.Mask != 0;
                continue;
            }
            let trusted = TRUSTED_SYSTEM_SIDS
                .iter()
                .any(|candidate| trustee.eq_ignore_ascii_case(candidate));
            let mask = match policy {
                Some(DirectoryPolicy::OwnerOnly) => u32::MAX,
                Some(_) => WRITE_MASK | FILE_DELETE_CHILD,
                None => {
                    FILE_DELETE_CHILD
                        | DELETE
                        | WRITE_DAC
                        | WRITE_OWNER
                        | GENERIC_ALL
                        | MAXIMUM_ALLOWED
                }
            };
            if !trusted && ace.Mask & mask != 0 {
                return false;
            }
        }
        policy != Some(DirectoryPolicy::OwnerOnly) || own
    }
    pub fn create_key(path: &Path) -> io::Result<File> {
        create_private(path, 0xc0000000 | DELETE)
    }

    pub fn create_lock(path: &Path) -> io::Result<File> {
        // A contender must be able to pin the file without sharing DELETE.
        // Only keys need deletion through their original creation handle.
        create_private(path, 0xc0000000)
    }

    fn create_private(path: &Path, access: u32) -> io::Result<File> {
        let sid = current_user_sid_string()?;
        let sd = SecurityDescriptor::from_sddl(&wide(&format!("O:{sid}D:P(A;;GA;;;{sid})")))?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        let h = unsafe {
            CreateFileW(
                wide_path(path).as_ptr(),
                access,
                3,
                &sa,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if h == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_handle(h) })
    }
    pub fn discard(file: &File) -> io::Result<()> {
        let flag = 1u32;
        if unsafe {
            SetFileInformationByHandle(
                file.as_raw_handle(),
                FileDispositionInfo,
                (&flag as *const u32).cast(),
                4,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
    pub fn publish(file: &File, path: &Path) -> io::Result<()> {
        let name = wide_path(&std::path::absolute(path)?);
        let len = name.len() - 1;
        let size = size_of::<FILE_RENAME_INFO>() + 2 * len;
        // Zero initialization leaves ReplaceIfExists false and RootDirectory null.
        let mut buf = vec![0usize; size.div_ceil(size_of::<usize>())];
        let raw = buf.as_mut_ptr().cast::<FILE_RENAME_INFO>();
        unsafe {
            (*raw).FileNameLength = (2 * len) as u32;
            ptr::copy_nonoverlapping(
                name.as_ptr(),
                ptr::addr_of_mut!((*raw).FileName).cast(),
                len,
            );
            if SetFileInformationByHandle(
                file.as_raw_handle(),
                FileRenameInfo,
                raw.cast(),
                size as u32,
            ) == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn test_current_user_sid() -> String {
        current_user_sid_string().expect("current user SID")
    }

    #[cfg(test)]
    pub(super) fn test_set_dacl(path: &Path, sddl: &str) {
        use windows_sys::Win32::Security::Authorization::SetNamedSecurityInfoW;
        use windows_sys::Win32::Security::GetSecurityDescriptorDacl;

        let descriptor = SecurityDescriptor::from_sddl(&wide(sddl)).expect("parse SDDL for test");
        let mut present = 0i32;
        let mut dacl: *mut ACL = ptr::null_mut();
        let mut defaulted = 0i32;
        let ok = unsafe {
            GetSecurityDescriptorDacl(descriptor.0, &mut present, &mut dacl, &mut defaulted)
        };
        assert_ne!(ok, 0, "read DACL from test SDDL");
        let name = wide_path(path);
        let status = unsafe {
            SetNamedSecurityInfoW(
                name.as_ptr(),
                SE_FILE_OBJECT,
                DACL_SECURITY_INFORMATION,
                ptr::null_mut(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        assert_eq!(status, 0, "apply test DACL to {}", path.display());
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};

    #[cfg(windows)]
    use super::verify_private_file;
    use super::{DirectoryPolicy, HomeError, HomeLayout, ensure_directory, resolve_home_path};

    #[test]
    fn resolve_home_path_prefers_explicit_then_environment_then_default() {
        let explicit = Path::new("/srv/explicit");
        let environment = OsStr::new("/srv/environment");
        let default = Path::new("/srv/default");

        assert_eq!(
            resolve_home_path(Some(explicit), Some(environment), Some(default)).unwrap(),
            PathBuf::from("/srv/explicit")
        );
        assert_eq!(
            resolve_home_path(None, Some(environment), Some(default)).unwrap(),
            PathBuf::from("/srv/environment")
        );
        assert_eq!(
            resolve_home_path(None, None, Some(default)).unwrap(),
            PathBuf::from("/srv/default")
        );
    }

    #[test]
    fn resolve_home_path_ignores_empty_values_and_reports_missing_home() {
        assert_eq!(
            resolve_home_path(
                Some(Path::new("")),
                Some(OsStr::new("")),
                Some(Path::new("/srv/default"))
            )
            .unwrap(),
            PathBuf::from("/srv/default")
        );
        assert!(matches!(
            resolve_home_path(Some(Path::new("")), Some(OsStr::new("")), None),
            Err(HomeError::MissingHome)
        ));
    }

    #[test]
    fn prepare_creates_full_private_layout_and_is_idempotent() {
        let temp = tempfile::tempdir().expect("temp directory");
        let root = temp.path().join("home");
        let home = HomeLayout::from_root(&root).expect("layout");
        home.prepare().expect("prepare layout");

        assert!(home.config_path().starts_with(&root));
        assert!(home.identity_dir().is_dir());
        assert!(home.services_dir().is_dir());
        assert!(home.data_dir().is_dir());
        assert!(home.logs_dir().is_dir());
        assert!(home.cache_dir().is_dir());
        assert_eq!(home.database_path(), home.data_dir().join("nexcab.sqlite"));
        assert_eq!(home.log_path(), home.logs_dir().join("nexcabd.log"));

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for directory in [
                home.root().to_path_buf(),
                home.identity_dir(),
                home.services_dir(),
                home.data_dir(),
                home.logs_dir(),
                home.cache_dir(),
            ] {
                let mode = std::fs::metadata(&directory)
                    .expect("directory metadata")
                    .permissions()
                    .mode()
                    & 0o777;
                assert_eq!(mode, 0o700, "unexpected mode for {}", directory.display());
            }
        }

        home.prepare().expect("repeated prepare is idempotent");
    }

    #[cfg(unix)]
    #[test]
    fn prepare_rejects_group_or_world_writable_root() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().expect("temp directory");
        let root = temp.path().join("home");
        let home = HomeLayout::from_root(&root).expect("layout");
        home.prepare().expect("prepare layout");
        std::fs::set_permissions(home.root(), std::fs::Permissions::from_mode(0o770))
            .expect("widen root permissions");

        assert!(matches!(
            home.prepare(),
            Err(HomeError::InsecureDirectory(path)) if path == home.root()
        ));
    }

    #[cfg(unix)]
    #[test]
    fn prepare_rejects_group_accessible_identity_directory() {
        use std::os::unix::fs::PermissionsExt;

        let temp = tempfile::tempdir().expect("temp directory");
        let root = temp.path().join("home");
        let home = HomeLayout::from_root(&root).expect("layout");
        home.prepare().expect("prepare layout");
        std::fs::set_permissions(home.identity_dir(), std::fs::Permissions::from_mode(0o755))
            .expect("widen identity directory permissions");

        assert!(matches!(
            home.prepare(),
            Err(HomeError::InsecureDirectory(path)) if path == home.identity_dir()
        ));
    }

    #[test]
    fn ensure_directory_rejects_non_directory_path() {
        let temp = tempfile::tempdir().expect("temp directory");
        let path = temp.path().join("plain-file");
        std::fs::write(&path, b"not a directory").expect("write file");

        assert!(matches!(
            ensure_directory(&path, DirectoryPolicy::NotGroupOrWorldWritable),
            Err(HomeError::NotADirectory(rejected)) if rejected == path
        ));
    }

    #[cfg(unix)]
    #[test]
    fn ensure_directory_rejects_symlinked_directory() {
        use std::os::unix::fs::symlink;

        let temp = tempfile::tempdir().expect("temp directory");
        let target = temp.path().join("target");
        std::fs::create_dir(&target).expect("create target");
        let link = temp.path().join("link");
        symlink(&target, &link).expect("create symlink");

        assert!(matches!(
            ensure_directory(&link, DirectoryPolicy::OwnerOnly),
            Err(HomeError::NotADirectory(rejected)) if rejected == link
        ));
    }

    #[cfg(windows)]
    #[test]
    fn prepare_creates_owner_only_dacl_and_is_idempotent() {
        let temp = tempfile::tempdir().expect("temp directory");
        let root = temp.path().join("home");
        let home = HomeLayout::from_root(&root).expect("layout");
        home.prepare()
            .expect("prepare creates protected directories");
        home.prepare()
            .expect("repeated prepare accepts owner-only DACLs");
    }

    #[cfg(windows)]
    #[test]
    fn prepare_rejects_identity_directory_with_foreign_trustee() {
        let temp = tempfile::tempdir().expect("temp directory");
        let root = temp.path().join("home");
        let home = HomeLayout::from_root(&root).expect("layout");
        home.prepare().expect("prepare layout");
        let owner = super::windows_acl::test_current_user_sid();
        // Add a read ACE for BUILTIN\Users on the identity directory.
        super::windows_acl::test_set_dacl(
            &home.identity_dir(),
            &format!("D:P(A;OICI;GA;;;{owner})(A;OICI;GR;;;S-1-5-32-545)"),
        );
        assert!(matches!(
            home.prepare(),
            Err(HomeError::InsecureDirectory(path)) if path == home.identity_dir()
        ));
    }

    #[cfg(windows)]
    #[test]
    fn prepare_rejects_root_writable_by_other_trustee() {
        let temp = tempfile::tempdir().expect("temp directory");
        let root = temp.path().join("home");
        let home = HomeLayout::from_root(&root).expect("layout");
        home.prepare().expect("prepare layout");
        let owner = super::windows_acl::test_current_user_sid();
        super::windows_acl::test_set_dacl(
            home.root(),
            &format!("D:P(A;OICI;GA;;;{owner})(A;OICI;GW;;;S-1-5-32-545)"),
        );
        assert!(matches!(
            home.prepare(),
            Err(HomeError::InsecureDirectory(path)) if path == home.root()
        ));
    }

    #[cfg(windows)]
    #[test]
    fn verify_private_file_rejects_file_readable_by_other_trustee() {
        let temp = tempfile::tempdir().expect("temp directory");
        let key = temp.path().join("node_key");
        drop(super::windows_acl::create_key(&key).expect("create private file"));
        std::fs::write(&key, b"test key placeholder").expect("write file");
        verify_private_file(&key).expect("fresh file is private to the current user");
        let owner = super::windows_acl::test_current_user_sid();
        super::windows_acl::test_set_dacl(
            &key,
            &format!("D:P(A;;GA;;;{owner})(A;;GR;;;S-1-5-32-545)"),
        );
        assert!(matches!(
            verify_private_file(&key),
            Err(HomeError::InsecureDirectory(path)) if path == key
        ));
        super::windows_acl::test_set_dacl(&key, &format!("D:P(A;;GA;;;{owner})"));
        verify_private_file(&key).expect("owner-only file passes");
    }
}
