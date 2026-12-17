//! Atomic creation and replacement of files.
//!
//! The contents are written to a short, unique temporary file in the same
//! directory, flushed and synced to disk, then installed with a hard link
//! (create-only) or renamed over the destination (replace). The temporary name
//! is independent of the final file name so the full 255-byte component limit
//! remains available to callers with long service group names.
//!
//! The install operation (hard link, rename, or remove) is the commit point:
//! before it, failures remove the temporary file and leave the destination
//! untouched; after it, the change is effective on disk even if the process
//! exits before returning a response to the caller. Post-install cleanup of a
//! temporary link and directory sync failures are deliberately best effort and
//! are not rolled back. Directory `sync_all` is performed only on Unix and its
//! errors are ignored; Windows performs no directory sync. These operations do
//! not claim power-loss atomicity and have not been crash-tested.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Writes a new file at `path` without replacing an existing file.
///
/// Returns `Ok(true)` when this call created the file, and `Ok(false)` when
/// the destination already existed (the existing file is left untouched).
/// On failure the temporary file is removed and the destination is unchanged.
pub(crate) fn write_new_file<E>(
    path: &Path,
    mode: u32,
    write: impl FnOnce(&mut File) -> Result<(), E>,
) -> Result<bool, E>
where
    E: From<io::Error>,
{
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let parent = match parent {
        Some(parent) => parent,
        None => {
            return Err(E::from(invalid_input(
                "file path must include a parent directory",
            )));
        }
    };
    if path.file_name().is_none() {
        return Err(E::from(invalid_input("file path must include a file name")));
    }
    let temp_path = next_temp_path(parent);

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let mut file = options.open(&temp_path).map_err(E::from)?;
    let write_result = write(&mut file).and_then(|()| {
        file.flush().map_err(E::from)?;
        file.sync_all().map_err(E::from)
    });
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }

    match fs::hard_link(&temp_path, path) {
        Ok(()) => {
            let _ = fs::remove_file(&temp_path);
            sync_directory(parent);
            Ok(true)
        }
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
            let _ = fs::remove_file(&temp_path);
            Ok(false)
        }
        Err(error) => {
            let _ = fs::remove_file(&temp_path);
            Err(E::from(error))
        }
    }
}

/// Writes or replaces a file at `path` atomically.
///
/// The contents are written to a unique temporary file in the same directory,
/// flushed to disk, and then renamed over the destination. On failure the
/// temporary file is removed and the destination is left unchanged.
pub(crate) fn write_replace_file<E>(
    path: &Path,
    mode: u32,
    write: impl FnOnce(&mut File) -> Result<(), E>,
) -> Result<(), E>
where
    E: From<io::Error>,
{
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty());
    let parent = match parent {
        Some(parent) => parent,
        None => {
            return Err(E::from(invalid_input(
                "file path must include a parent directory",
            )));
        }
    };
    if path.file_name().is_none() {
        return Err(E::from(invalid_input("file path must include a file name")));
    }
    let temp_path = next_temp_path(parent);

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;

    let mut file = options.open(&temp_path).map_err(E::from)?;
    let write_result = write(&mut file).and_then(|()| {
        file.flush().map_err(E::from)?;
        file.sync_all().map_err(E::from)
    });
    drop(file);
    if let Err(error) = write_result {
        let _ = fs::remove_file(&temp_path);
        return Err(error);
    }

    if let Err(error) = fs::rename(&temp_path, path) {
        let _ = fs::remove_file(&temp_path);
        return Err(E::from(error));
    }
    sync_directory(parent);
    Ok(())
}

fn invalid_input(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

/// Builds a short temporary name independent of the final file name.
///
/// The `.tmp` suffix is ignored by service directory loading. Keeping this
/// component short avoids exceeding platform filename limits when the final
/// `<group_id>.toml` name is near its 255-byte boundary.
pub(crate) fn next_temp_path(parent: &Path) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(
        ".nexcab-tmp-{}-{}-{}.tmp",
        std::process::id(),
        nonce,
        counter
    ))
}

/// Best-effort durability aid after a successful file install.
///
/// The install itself is the commit point; errors opening or syncing the
/// directory are intentionally ignored because the file operation already
/// succeeded and cannot be rolled back safely. Windows performs no directory
/// sync. Callers must not treat this as a power-loss consistency guarantee.
pub(crate) fn sync_directory(directory: &Path) {
    #[cfg(unix)]
    {
        if let Ok(handle) = File::open(directory) {
            let _ = handle.sync_all();
        }
    }
    #[cfg(not(unix))]
    {
        let _ = directory;
    }
}
