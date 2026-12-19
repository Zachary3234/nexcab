//! Unix domain socket implementation of the local administration IPC.
//!
//! Security properties:
//! - the socket file is created with mode `0600` and is usable only by the
//!   effective user that owns it;
//! - a parent directory created by this module uses mode `0700`;
//! - an existing parent directory must be owned by the current effective user
//!   and must not be group- or world-writable;
//! - clients refuse to connect to a socket that is not owned by the current
//!   effective user, and on Linux verify the connected peer credentials;
//! - a live endpoint is never replaced; a stale socket file left by a crashed
//!   process is replaced on bind;
//! - the socket file is removed when the listener is dropped, guarded by the
//!   device and inode recorded at bind time.

use std::fs;
use std::io::{self, Read, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

use super::{AdminEndpoint, IpcError};

/// Maximum Unix socket path length in bytes, excluding the NUL terminator.
/// Linux `sun_path` holds 108 bytes including the terminator.
const MAX_SOCKET_PATH_BYTES: usize = 107;

const SOCKET_FILE_MODE: u32 = 0o600;
const CREATED_DIRECTORY_MODE: u32 = 0o700;
/// Group- or world-writable bits are rejected for an existing parent directory.
const UNSAFE_DIRECTORY_BITS: u32 = 0o022;

/// Listening endpoint for the local administration plane.
#[derive(Debug)]
pub struct IpcListener {
    inner: UnixListener,
    endpoint: AdminEndpoint,
    socket_identity: Option<(u64, u64)>,
}

impl IpcListener {
    /// Binds the local administration socket at the given endpoint.
    pub fn bind(endpoint: &AdminEndpoint) -> Result<Self, IpcError> {
        let path = endpoint.as_path();
        validate_socket_path(path)?;
        prepare_parent_directory(path)?;
        remove_stale_socket(path)?;
        let inner = UnixListener::bind(path).map_err(IpcError::Io)?;
        let metadata = fs::symlink_metadata(path).map_err(IpcError::Io)?;
        let identity = (metadata.dev(), metadata.ino());
        if let Err(error) = fs::set_permissions(path, fs::Permissions::from_mode(SOCKET_FILE_MODE))
        {
            let _ = fs::remove_file(path);
            return Err(IpcError::Io(error));
        }
        Ok(Self {
            inner,
            endpoint: endpoint.clone(),
            socket_identity: Some(identity),
        })
    }

    /// Returns the endpoint this listener is bound to.
    pub fn endpoint(&self) -> &AdminEndpoint {
        &self.endpoint
    }

    /// Waits for one local client connection.
    pub fn accept(&self) -> Result<IpcStream, IpcError> {
        let (stream, _address) = self.inner.accept().map_err(IpcError::Io)?;
        Ok(IpcStream { inner: stream })
    }

    /// Waits up to `timeout` for one local client connection.
    ///
    /// Returns `Ok(None)` when no client connected within the timeout or when
    /// the wait was interrupted by a signal, so callers can re-check shutdown
    /// state without blocking forever in `accept`.
    pub fn accept_timeout(&self, timeout: Duration) -> Result<Option<IpcStream>, IpcError> {
        use std::os::fd::AsRawFd;

        let timeout_millis = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
        let mut descriptor = libc::pollfd {
            fd: self.inner.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: the pollfd describes a valid descriptor owned by this listener.
        let ready = unsafe { libc::poll(&mut descriptor, 1, timeout_millis) };
        if ready == 0 {
            return Ok(None);
        }
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                return Ok(None);
            }
            return Err(IpcError::Io(error));
        }
        if descriptor.revents & libc::POLLIN == 0 {
            return Err(IpcError::Io(io::Error::other(format!(
                "unexpected admin listener poll events: {}",
                descriptor.revents
            ))));
        }
        let (stream, _address) = self.inner.accept().map_err(IpcError::Io)?;
        Ok(Some(IpcStream { inner: stream }))
    }
}

impl Drop for IpcListener {
    fn drop(&mut self) {
        let Some((device, inode)) = self.socket_identity else {
            return;
        };
        let path = self.endpoint.as_path();
        if let Ok(metadata) = fs::symlink_metadata(path)
            && metadata.dev() == device
            && metadata.ino() == inode
        {
            let _ = fs::remove_file(path);
        }
    }
}

/// Connected local administration stream.
#[derive(Debug)]
pub struct IpcStream {
    inner: UnixStream,
}

impl IpcStream {
    /// Connects to a local administration endpoint.
    ///
    /// The socket must be owned by the current effective user. A socket owned
    /// by a different user or with insufficient permissions is reported as
    /// [`IpcError::AccessDenied`] instead of being connected.
    pub fn connect(endpoint: &AdminEndpoint) -> Result<Self, IpcError> {
        let path = endpoint.as_path();
        validate_socket_path(path)?;
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(IpcError::NotRunning);
            }
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                return Err(IpcError::AccessDenied);
            }
            Err(error) => return Err(IpcError::Io(error)),
            Ok(metadata) if !metadata.file_type().is_socket() => {
                return Err(IpcError::EndpointOccupied(path.to_path_buf()));
            }
            Ok(metadata) => {
                if metadata.uid() != current_euid() {
                    return Err(IpcError::AccessDenied);
                }
            }
        }
        match UnixStream::connect(path) {
            Ok(inner) => {
                verify_peer_user(&inner)?;
                Ok(Self { inner })
            }
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                Err(IpcError::NotRunning)
            }
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                Err(IpcError::AccessDenied)
            }
            Err(error) => Err(IpcError::Io(error)),
        }
    }
}

impl IpcStream {
    /// Enables or disables non-blocking mode on the underlying socket.
    pub fn set_nonblocking(&self, nonblocking: bool) -> Result<(), IpcError> {
        self.inner
            .set_nonblocking(nonblocking)
            .map_err(IpcError::Io)
    }

    /// Waits until the stream is readable or `timeout` expires.
    ///
    /// Returns `Ok(true)` when the stream is ready and `Ok(false)` when the
    /// timeout expires or the wait is interrupted by a signal.
    pub fn wait_readable(&self, timeout: Duration) -> Result<bool, IpcError> {
        self.wait(libc::POLLIN, timeout)
    }

    /// Waits until the stream is writable or `timeout` expires.
    ///
    /// Returns `Ok(true)` when the stream is ready and `Ok(false)` when the
    /// timeout expires or the wait is interrupted by a signal.
    pub fn wait_writable(&self, timeout: Duration) -> Result<bool, IpcError> {
        self.wait(libc::POLLOUT, timeout)
    }

    fn wait(&self, events: libc::c_short, timeout: Duration) -> Result<bool, IpcError> {
        use std::os::fd::AsRawFd;

        let timeout_millis = timeout.as_millis().min(i32::MAX as u128) as libc::c_int;
        let mut descriptor = libc::pollfd {
            fd: self.inner.as_raw_fd(),
            events,
            revents: 0,
        };
        // SAFETY: the pollfd describes a valid descriptor owned by this stream.
        let ready = unsafe { libc::poll(&mut descriptor, 1, timeout_millis) };
        if ready == 0 {
            return Ok(false);
        }
        if ready < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                return Ok(false);
            }
            return Err(IpcError::Io(error));
        }
        Ok(true)
    }
}

impl Read for IpcStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buffer)
    }
}

impl Write for IpcStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        self.inner.write(buffer)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

/// Returns the effective user id of the current process.
fn current_euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

/// Confirms that the connected server runs under the same effective user.
#[cfg(any(target_os = "linux", target_os = "android"))]
fn verify_peer_user(stream: &UnixStream) -> Result<(), IpcError> {
    use std::os::fd::AsRawFd;

    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the buffer and length describe an initialized `ucred` value.
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if result != 0 {
        return Err(IpcError::Io(io::Error::last_os_error()));
    }
    if credentials.uid != current_euid() {
        return Err(IpcError::AccessDenied);
    }
    Ok(())
}

/// Peer credential checks are not available on this platform.
#[cfg(not(any(target_os = "linux", target_os = "android")))]
fn verify_peer_user(_stream: &UnixStream) -> Result<(), IpcError> {
    Ok(())
}

fn validate_socket_path(path: &Path) -> Result<(), IpcError> {
    if path.as_os_str().is_empty() {
        return Err(IpcError::InvalidEndpoint(
            "socket path must not be empty".to_owned(),
        ));
    }
    if path.as_os_str().as_bytes().len() > MAX_SOCKET_PATH_BYTES {
        return Err(IpcError::EndpointPathTooLong);
    }
    Ok(())
}

fn prepare_parent_directory(path: &Path) -> Result<(), IpcError> {
    let Some(parent) = path.parent() else {
        return Err(IpcError::InvalidEndpoint(
            "socket path must include a directory".to_owned(),
        ));
    };
    if parent.as_os_str().is_empty() {
        return Err(IpcError::InvalidEndpoint(
            "socket path must include a directory".to_owned(),
        ));
    }
    match fs::symlink_metadata(parent) {
        Ok(metadata) => {
            if !metadata.file_type().is_dir() {
                return Err(IpcError::InsecureDirectory(parent.to_path_buf()));
            }
            if metadata.uid() != current_euid() {
                return Err(IpcError::InsecureDirectory(parent.to_path_buf()));
            }
            let mode = metadata.permissions().mode();
            if mode & UNSAFE_DIRECTORY_BITS != 0 {
                return Err(IpcError::InsecureDirectory(parent.to_path_buf()));
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => fs::DirBuilder::new()
            .recursive(true)
            .mode(CREATED_DIRECTORY_MODE)
            .create(parent)
            .map_err(IpcError::Io),
        Err(error) => Err(IpcError::Io(error)),
    }
}

/// Removes a stale socket file; refuses to replace a live server or a non-socket file.
fn remove_stale_socket(path: &Path) -> Result<(), IpcError> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(IpcError::Io(error)),
        Ok(metadata) => {
            if !metadata.file_type().is_socket() {
                return Err(IpcError::EndpointOccupied(path.to_path_buf()));
            }
            match UnixStream::connect(path) {
                Ok(_live_connection) => Err(IpcError::EndpointInUse),
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::ConnectionRefused | io::ErrorKind::NotFound
                    ) =>
                {
                    fs::remove_file(path).map_err(IpcError::Io)
                }
                Err(error) => Err(IpcError::Io(error)),
            }
        }
    }
}
