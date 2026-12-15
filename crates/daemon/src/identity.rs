//! Local node identity persistence.
//!
//! The node identity is an Ed25519 key pair stored at `identity/node_key` in
//! OpenSSH private key format. Creation is first-writer-wins and never replaces
//! an existing identity file; an existing, malformed, or insecure key file is
//! reported as an error instead of silently regenerating the identity.
//!
//! Private key material is never formatted by [`Identity`]'s `Debug`
//! implementation and is never included in error messages. On Unix the key file
//! must be owner-only (`0600`) and the identity directory must have no group or
//! other permission bits (`0700`). On Windows the identity directory is created
//! with an explicit protected owner-only DACL, and both the existing directory
//! and key file must have a DACL that only allows the current user, SYSTEM, or
//! Administrators; any other trustee or an uninspectable DACL is reported as
//! insecure instead of being silently repaired or replaced.

use std::fmt;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

use nexcab_platform::paths::{DirectoryPolicy, HomeError, ensure_directory, verify_private_file};
use nexcab_transport::{NodeKeypair, TransportError};

use crate::atomic_file::write_new_file;

/// File name of the private key inside the identity directory.
pub const NODE_KEY_FILE_NAME: &str = "node_key";

const KEY_FILE_MODE: u32 = 0o600;

/// Failures while loading or creating the local identity.
#[derive(Debug)]
pub enum IdentityError {
    /// The identity directory failed validation or creation.
    Directory(HomeError),
    /// Filesystem operation failed.
    Io(io::Error),
    /// Key generation, encoding, or parsing failed.
    Key(TransportError),
    /// The key file has unsafe permissions on Unix.
    InsecurePermissions(PathBuf),
    /// The key path exists but is not a regular file (for example a symlink or directory).
    NotAFile(PathBuf),
}

impl fmt::Display for IdentityError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Directory(error) => write!(formatter, "identity directory error: {error}"),
            Self::Io(error) => write!(formatter, "identity I/O error: {error}"),
            Self::Key(error) => write!(formatter, "node key error: {error}"),
            Self::InsecurePermissions(path) => write!(
                formatter,
                "identity key file permissions are too open: {}",
                path.display()
            ),
            Self::NotAFile(path) => write!(
                formatter,
                "identity key path is not a regular file: {}",
                path.display()
            ),
        }
    }
}

impl std::error::Error for IdentityError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Directory(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Key(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for IdentityError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<HomeError> for IdentityError {
    fn from(error: HomeError) -> Self {
        Self::Directory(error)
    }
}

impl From<TransportError> for IdentityError {
    fn from(error: TransportError) -> Self {
        Self::Key(error)
    }
}

/// Loaded local node identity.
pub struct Identity {
    keypair: NodeKeypair,
    node_id: String,
    created: bool,
}

impl fmt::Debug for Identity {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Identity")
            .field("node_id", &self.node_id)
            .field("created", &self.created)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Loads the persisted identity, or creates and persists a new one when the
    /// key file does not exist.
    ///
    /// Repeated calls with an existing key file load the same identity and do
    /// not rewrite the key file. A malformed, insecure, or non-regular key path
    /// is reported as an error and never replaced.
    pub fn load_or_create(identity_dir: &Path) -> Result<Self, IdentityError> {
        ensure_directory(identity_dir, DirectoryPolicy::OwnerOnly)?;
        let key_path = identity_dir.join(NODE_KEY_FILE_NAME);
        match fs::symlink_metadata(&key_path) {
            Ok(metadata) => {
                let keypair = read_key_file(&key_path, &metadata)?;
                Ok(Self::from_existing(keypair))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Self::create_new(&key_path),
            Err(error) => Err(IdentityError::Io(error)),
        }
    }

    fn create_new(key_path: &Path) -> Result<Self, IdentityError> {
        let keypair = NodeKeypair::generate().map_err(IdentityError::Key)?;
        let created = write_new_file::<IdentityError>(key_path, KEY_FILE_MODE, |file| {
            keypair.write_openssh(file)?;
            Ok(())
        })?;
        if created {
            let node_id = keypair.node_id();
            return Ok(Self {
                keypair,
                node_id,
                created: true,
            });
        }
        // Another initializer won the race; discard the generated key and load
        // the persisted identity instead.
        let metadata = fs::symlink_metadata(key_path).map_err(IdentityError::Io)?;
        let existing = read_key_file(key_path, &metadata)?;
        Ok(Self::from_existing(existing))
    }

    fn from_existing(keypair: NodeKeypair) -> Self {
        let node_id = keypair.node_id();
        Self {
            keypair,
            node_id,
            created: false,
        }
    }

    /// Returns the stable node id (64 lower-case hex characters).
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Returns whether this call created the persisted identity.
    pub fn created(&self) -> bool {
        self.created
    }

    /// Returns the underlying node key pair for transport configuration.
    pub fn keypair(&self) -> &NodeKeypair {
        &self.keypair
    }
}

fn read_key_file(key_path: &Path, metadata: &fs::Metadata) -> Result<NodeKeypair, IdentityError> {
    if !metadata.file_type().is_file() {
        return Err(IdentityError::NotAFile(key_path.to_path_buf()));
    }
    if verify_private_file(key_path).is_err() {
        return Err(IdentityError::InsecurePermissions(key_path.to_path_buf()));
    }
    let pem = fs::read(key_path).map_err(IdentityError::Io)?;
    NodeKeypair::from_openssh(&pem).map_err(IdentityError::Key)
}
