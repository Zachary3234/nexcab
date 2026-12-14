//! Atomic creation of files that must never replace an existing file.
//!
//! The contents are written to a unique temporary file in the same directory,
//! flushed to disk, and then installed with a hard link. A hard link fails
//! atomically when the destination already exists, so concurrent initializers
//! converge on a single first writer and never overwrite the winning file.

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
    let file_name = match path.file_name() {
        Some(name) => name.to_string_lossy(),
        None => return Err(E::from(invalid_input("file path must include a file name"))),
    };
    let temp_path = next_temp_path(parent, &file_name);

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
    let file_name = match path.file_name() {
        Some(name) => name.to_string_lossy(),
        None => return Err(E::from(invalid_input("file path must include a file name"))),
    };
    let temp_path = next_temp_path(parent, &file_name);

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

fn next_temp_path(parent: &Path, file_name: &str) -> PathBuf {
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_nanos())
        .unwrap_or(0);
    let counter = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    parent.join(format!(
        ".{file_name}.{}.{}.{}.tmp",
        std::process::id(),
        nonce,
        counter
    ))
}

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
