//! Unix domain socket implementation of the local administration IPC.
//!
//! Security properties:
//! - the socket file is created with mode `0600`;
//! - a parent directory created by this module uses mode `0700`;
//! - an existing parent directory must not be group- or world-writable;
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
}

impl Drop for IpcListener {
    fn drop(&mut self) {
        let Some((device, inode)) = self.socket_identity else {
            return;
        };
        let path = self.endpoint.as_path();
        if let Ok(metadata) = fs::symlink_metadata(path) {
            if metadata.dev() == device && metadata.ino() == inode {
                let _ = fs::remove_file(path);
            }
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
    pub fn connect(endpoint: &AdminEndpoint) -> Result<Self, IpcError> {
        let path = endpoint.as_path();
        validate_socket_path(path)?;
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(IpcError::NotRunning);
            }
            Err(error) => return Err(IpcError::Io(error)),
            Ok(metadata) if !metadata.file_type().is_socket() => {
                return Err(IpcError::EndpointOccupied(path.to_path_buf()));
            }
            Ok(_) => {}
        }
        match UnixStream::connect(path) {
            Ok(inner) => Ok(Self { inner }),
            Err(error) if error.kind() == io::ErrorKind::ConnectionRefused => {
                Err(IpcError::NotRunning)
            }
            Err(error) => Err(IpcError::Io(error)),
        }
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
