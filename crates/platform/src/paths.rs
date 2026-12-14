//! Node home directory resolution and private directory layout.
//!
//! Resolution precedence follows the recorded decision: an explicit
//! `--home` style path wins over the `NEXCAB_HOME` environment variable, which
//! wins over the platform default (`~/.nexcab`).
//!
//! Directories created by this module use owner-only permissions (`0700`) on
//! Unix. Existing directories are validated with the same private-directory
//! policy as the CAB-002 administration endpoint: a managed directory must not
//! be a symlink or non-directory, and must not be writable by group or other;
//! the identity directory is stricter and must not be accessible by group or
//! other at all. Windows relies on the default per-user profile ACLs.

use std::ffi::OsStr;
use std::fmt;
use std::io;
use std::path::{Path, PathBuf};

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

#[cfg(not(unix))]
fn check_directory_permissions(
    _path: &Path,
    _metadata: &std::fs::Metadata,
    _policy: DirectoryPolicy,
) -> Result<(), HomeError> {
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
    #[cfg(not(unix))]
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

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::path::{Path, PathBuf};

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
}
