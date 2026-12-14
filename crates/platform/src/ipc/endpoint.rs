//! Platform-specific administration endpoint identifiers.

use std::fmt;
#[cfg(unix)]
use std::path::PathBuf;

use super::IpcError;

/// Identifies the local administration endpoint for the current user.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminEndpoint {
    #[cfg(unix)]
    path: PathBuf,
    #[cfg(windows)]
    pipe_path: String,
}

impl AdminEndpoint {
    /// Derives the default per-user administration endpoint.
    ///
    /// On Unix this is `$XDG_RUNTIME_DIR/nexcab/admin.sock`. On Windows this is
    /// the per-user named pipe `\\.\pipe\nexcab-admin-<USERNAME>`; local named
    /// pipes are not reachable over the network and remote clients are rejected.
    pub fn default_for_user() -> Result<Self, IpcError> {
        #[cfg(unix)]
        {
            unix_endpoint_from_runtime_dir(std::env::var_os("XDG_RUNTIME_DIR").as_deref())
        }
        #[cfg(windows)]
        {
            let user = std::env::var("USERNAME")
                .ok()
                .filter(|value| !value.is_empty())
                .unwrap_or_else(|| "default".to_owned());
            Self::from_pipe_name(format!("nexcab-admin-{user}"))
        }
    }

    /// Builds a Unix domain socket endpoint from a filesystem path.
    #[cfg(unix)]
    pub fn from_path(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    /// Returns the socket path of a Unix endpoint.
    #[cfg(unix)]
    pub fn as_path(&self) -> &std::path::Path {
        &self.path
    }

    /// Builds a Windows named pipe endpoint from a bare pipe name.
    ///
    /// The name must be non-empty and must not contain path separators.
    #[cfg(windows)]
    pub fn from_pipe_name(name: impl AsRef<str>) -> Result<Self, IpcError> {
        let name = name.as_ref();
        if name.is_empty() || name.contains('\\') || name.contains('/') {
            return Err(IpcError::InvalidEndpoint(format!(
                "invalid named pipe name: {name:?}"
            )));
        }
        Ok(Self {
            pipe_path: format!(r"\\.\pipe\{name}"),
        })
    }

    /// Returns the full pipe path of a Windows endpoint.
    #[cfg(windows)]
    pub fn as_pipe_path(&self) -> &str {
        &self.pipe_path
    }
}

impl fmt::Display for AdminEndpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        #[cfg(unix)]
        {
            write!(formatter, "{}", self.path.display())
        }
        #[cfg(windows)]
        {
            write!(formatter, "{}", self.pipe_path)
        }
    }
}

/// Derives the Unix endpoint from an optional runtime directory value.
#[cfg(unix)]
pub(crate) fn unix_endpoint_from_runtime_dir(
    runtime_dir: Option<&std::ffi::OsStr>,
) -> Result<AdminEndpoint, IpcError> {
    let runtime_dir = runtime_dir
        .filter(|value| !value.is_empty())
        .ok_or(IpcError::MissingRuntimeDir)?;
    Ok(AdminEndpoint::from_path(
        PathBuf::from(runtime_dir).join("nexcab").join("admin.sock"),
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use std::ffi::OsStr;
    use std::path::PathBuf;

    use super::{AdminEndpoint, unix_endpoint_from_runtime_dir};
    use crate::IpcError;

    #[test]
    fn runtime_dir_derives_admin_socket() {
        let endpoint = unix_endpoint_from_runtime_dir(Some(OsStr::new("/run/user/1000")))
            .expect("runtime dir should derive an endpoint");
        assert_eq!(
            endpoint.as_path(),
            PathBuf::from("/run/user/1000/nexcab/admin.sock")
        );
    }

    #[test]
    fn missing_runtime_dir_is_reported() {
        assert!(matches!(
            unix_endpoint_from_runtime_dir(None),
            Err(IpcError::MissingRuntimeDir)
        ));
        assert!(matches!(
            unix_endpoint_from_runtime_dir(Some(OsStr::new(""))),
            Err(IpcError::MissingRuntimeDir)
        ));
    }

    #[test]
    fn endpoint_display_uses_path() {
        let endpoint = AdminEndpoint::from_path("/run/user/1000/nexcab/admin.sock");
        assert_eq!(endpoint.to_string(), "/run/user/1000/nexcab/admin.sock");
    }
}
