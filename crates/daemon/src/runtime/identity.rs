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
#[cfg(not(windows))]
use std::fs;
use std::io;
use std::path::{Path, PathBuf};

#[cfg(not(windows))]
use nexcab_platform::paths::verify_private_file;
use nexcab_platform::paths::{DirectoryPolicy, HomeError, ensure_directory};
#[cfg(not(windows))]
use nexcab_platform::paths::{DirectoryState, inspect_directory};
use nexcab_transport::{NodeKeypair, TransportError};

#[cfg(not(windows))]
use crate::atomic::write_new_file;

/// File name of the private key inside the identity directory.
pub const NODE_KEY_FILE_NAME: &str = "node_key";

#[cfg(not(windows))]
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
    /// An existing identity was required but the directory or key file is missing.
    Missing(PathBuf),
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
            Self::Missing(path) => write!(
                formatter,
                "existing identity is missing (restore the identity or use a new isolated home): {}",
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
        #[cfg(windows)]
        {
            windows::load(identity_dir, &key_path)
        }
        #[cfg(not(windows))]
        match fs::symlink_metadata(&key_path) {
            Ok(metadata) => {
                let keypair = read_key_file(&key_path, &metadata)?;
                Ok(Self::from_existing(keypair))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => Self::create_new(&key_path),
            Err(error) => Err(IdentityError::Io(error)),
        }
    }

    /// Loads an existing persisted identity without creating directories or a
    /// key file. Missing, insecure, non-regular, or malformed identities are
    /// reported as errors and never regenerated.
    pub fn load_existing(identity_dir: &Path) -> Result<Self, IdentityError> {
        #[cfg(windows)]
        {
            let key_path = identity_dir.join(NODE_KEY_FILE_NAME);
            windows::load_existing(identity_dir, &key_path)
        }
        #[cfg(not(windows))]
        {
            if inspect_directory(identity_dir, DirectoryPolicy::OwnerOnly)?
                == DirectoryState::Missing
            {
                return Err(IdentityError::Missing(identity_dir.to_path_buf()));
            }
            let key_path = identity_dir.join(NODE_KEY_FILE_NAME);
            match fs::symlink_metadata(&key_path) {
                Ok(metadata) => {
                    let keypair = read_key_file(&key_path, &metadata)?;
                    Ok(Self::from_existing(keypair))
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    Err(IdentityError::Missing(key_path))
                }
                Err(error) => Err(IdentityError::Io(error)),
            }
        }
    }

    #[cfg(not(windows))]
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

#[cfg(not(windows))]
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

#[cfg(windows)]
mod windows {
    use super::*;
    use nexcab_platform::paths::windows_acl as acl;
    use std::io::{Read, Write};
    use std::time::{Duration, Instant};

    #[cfg(test)]
    type Hook = Box<dyn Fn(&str) -> io::Result<()>>;
    #[cfg(test)]
    thread_local! {
        static HOOK: std::cell::RefCell<Option<Hook>>=const {std::cell::RefCell::new(None)};
    }
    #[cfg(test)]
    fn observe(stage: &str) -> io::Result<()> {
        HOOK.with(|hook| hook.borrow().as_ref().map_or(Ok(()), |f| f(stage)))
    }

    pub(super) fn load(dir: &Path, key: &Path) -> Result<Identity, IdentityError> {
        let _chain = acl::ancestors(dir)?;
        let _pin = acl::pin(dir, DirectoryPolicy::OwnerOnly)?;
        let mut deadline = None;
        loop {
            match acl::existing(key) {
                Ok(mut file) => {
                    acl::verify_key(&file, false)
                        .map_err(|_| IdentityError::InsecurePermissions(key.to_owned()))?;
                    #[cfg(test)]
                    observe("verified")?;
                    let mut pem = Vec::new();
                    file.read_to_end(&mut pem)?;
                    return Ok(Identity::from_existing(NodeKeypair::from_openssh(&pem)?));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound && deadline.is_none() => {
                    if let Some(result) = install(dir, key)? {
                        return Ok(result);
                    }
                }
                Err(e) if e.raw_os_error() == Some(32) || e.kind() == io::ErrorKind::NotFound => {
                    #[cfg(test)]
                    observe("busy")?;
                }
                Err(e) => return Err(e.into()),
            }
            let end = *deadline.get_or_insert_with(|| Instant::now() + Duration::from_secs(2));
            std::thread::sleep(
                end.saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(10)),
            );
            if Instant::now() >= end {
                return Err(io::Error::new(io::ErrorKind::TimedOut, "IdentityBusy").into());
            }
        }
    }

    pub(super) fn load_existing(dir: &Path, key: &Path) -> Result<Identity, IdentityError> {
        let _chain = acl::ancestors(dir)?;
        let _pin = acl::pin(dir, DirectoryPolicy::OwnerOnly)?;
        match acl::existing(key) {
            Ok(mut file) => {
                acl::verify_key(&file, false)
                    .map_err(|_| IdentityError::InsecurePermissions(key.to_owned()))?;
                let mut pem = Vec::new();
                file.read_to_end(&mut pem)?;
                Ok(Identity::from_existing(NodeKeypair::from_openssh(&pem)?))
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                Err(IdentityError::Missing(key.to_path_buf()))
            }
            Err(error) => Err(error.into()),
        }
    }

    fn install(dir: &Path, key: &Path) -> Result<Option<Identity>, IdentityError> {
        let pair = NodeKeypair::generate()?;
        let mut file = acl::create_key(&crate::atomic::next_temp_path(dir))?;
        let before = (|| -> Result<_, IdentityError> {
            let id = acl::verify_key(&file, true)?;
            #[cfg(test)]
            observe("before_write")?;
            pair.write_openssh(&mut file)?;
            file.flush()?;
            file.sync_all()?;
            if acl::verify_key(&file, true)? != id {
                return Err(io::Error::other("ObjectIdentityMismatch").into());
            }
            #[cfg(test)]
            observe("prepared")?;
            Ok(id)
        })();
        let id = match before {
            Ok(id) => id,
            Err(e) => {
                acl::discard(&file)?;
                return Err(e);
            }
        };
        if let Err(e) = acl::publish(&file, key) {
            acl::discard(&file)?;
            if e.kind() == io::ErrorKind::AlreadyExists {
                return Ok(None);
            }
            return Err(e.into());
        }
        // Publication is irreversible, even if post-commit verification fails.
        #[cfg(test)]
        observe("published")?;
        if acl::verify_key(&file, true).ok() != Some(id) {
            return Err(io::Error::other("PostCommitVerifyFailed").into());
        }
        drop(file);
        Ok(Some(Identity {
            node_id: pair.node_id(),
            keypair: pair,
            created: true,
        }))
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use std::sync::{Arc, Barrier, mpsc};
        fn hook(f: impl Fn(&str) -> io::Result<()> + 'static) {
            HOOK.with(|h| *h.borrow_mut() = Some(Box::new(f)))
        }
        #[test]
        fn collision_then_read_after_close() {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("id");
            let barrier = Arc::new(Barrier::new(2));
            let (tx, rx) = mpsc::channel();
            let rx = Arc::new(std::sync::Mutex::new(rx));
            let results = std::thread::scope(|s| {
                let jobs: Vec<_> = (0..2)
                    .map(|_| {
                        let (b, t, r, d) = (barrier.clone(), tx.clone(), rx.clone(), dir.clone());
                        s.spawn(move || {
                            hook(move |stage| {
                                match stage {
                                    "prepared" => {
                                        b.wait();
                                    }
                                    "published" => {
                                        r.lock()
                                            .unwrap()
                                            .recv_timeout(Duration::from_secs(5))
                                            .unwrap();
                                    }
                                    "busy" => {
                                        t.send(()).unwrap();
                                    }
                                    _ => (),
                                }
                                Ok(())
                            });
                            Identity::load_or_create(&d).unwrap()
                        })
                    })
                    .collect();
                jobs.into_iter()
                    .map(|j| j.join().unwrap())
                    .collect::<Vec<_>>()
            });
            assert_eq!(results[0].node_id(), results[1].node_id());
            assert_ne!(results[0].created(), results[1].created());
            assert_eq!(dir.read_dir().unwrap().count(), 1);
        }
        #[test]
        fn busy_is_bounded() {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("id");
            ensure_directory(&dir, DirectoryPolicy::OwnerOnly).unwrap();
            let f = acl::create_key(&dir.join(NODE_KEY_FILE_NAME)).unwrap();
            let start = Instant::now();
            let e = Identity::load_or_create(&dir).unwrap_err();
            assert!(e.to_string().contains("IdentityBusy"));
            assert!((2000..5000).contains(&start.elapsed().as_millis()));
            drop(f);
        }
        #[test]
        fn publication_is_irreversible_and_reader_pins_object() {
            let tmp = tempfile::tempdir().unwrap();
            let dir = tmp.path().join("id");
            for at in ["before_write", "published"] {
                hook(move |s| {
                    if s == at {
                        Err(io::Error::other("injected"))
                    } else {
                        Ok(())
                    }
                });
                assert!(
                    Identity::load_or_create(&dir)
                        .unwrap_err()
                        .to_string()
                        .contains("injected")
                );
                assert_eq!(
                    dir.read_dir().unwrap().count(),
                    usize::from(at == "published")
                );
            }
            let path = dir.join(NODE_KEY_FILE_NAME);
            let expected = NodeKeypair::from_openssh(std::fs::read(&path).unwrap())
                .unwrap()
                .node_id();
            hook(move |s| {
                if s == "verified" {
                    use std::os::windows::fs::OpenOptionsExt;
                    let e = std::fs::OpenOptions::new()
                        .access_mode(0x10000)
                        .open(&path)
                        .unwrap_err();
                    assert_eq!(e.raw_os_error(), Some(32));
                }
                Ok(())
            });
            assert_eq!(Identity::load_or_create(&dir).unwrap().node_id(), expected);
        }
    }
}
