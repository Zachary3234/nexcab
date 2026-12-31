//! Expand NTFS short names in the parent of a program-owned temporary directory.

use std::{
    ffi::OsString,
    fs, io,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        fs::MetadataExt,
    },
    path::{Component, Path, PathBuf, Prefix},
};
use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_REPARSE_POINT, GetLongPathNameW};

pub(super) fn long_directory(path: &Path) -> io::Result<PathBuf> {
    let invalid = || {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected an absolute Windows temporary directory",
        )
    };
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return Err(invalid());
    };
    if !matches!(prefix.kind(), Prefix::Disk(_)) || components.next() != Some(Component::RootDir) {
        return Err(invalid());
    }
    let mut parent = PathBuf::from(prefix.as_os_str());
    parent.push(r"\");
    nexcab_daemon::storage::volume::require_local(&parent)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;

    let mut expanded = vec![0u16; 32768];
    for component in components {
        let Component::Normal(name) = component else {
            return Err(invalid());
        };
        let candidate = parent.join(name);
        // Check each component before looking up any child through it.
        let metadata = fs::symlink_metadata(&candidate)?;
        if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("reparse point in Windows path: {}", candidate.display()),
            ));
        }
        if !metadata.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::NotADirectory,
                format!("expected a Windows directory: {}", candidate.display()),
            ));
        }
        let name: Vec<_> = candidate.as_os_str().encode_wide().chain([0]).collect();
        // SAFETY: name is NUL-terminated and the output buffer has the given capacity.
        let length = unsafe {
            GetLongPathNameW(name.as_ptr(), expanded.as_mut_ptr(), expanded.len() as u32)
        } as usize;
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        if length >= expanded.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Windows temporary directory path is too long",
            ));
        }
        parent = OsString::from_wide(&expanded[..length]).into();
    }
    Ok(parent)
}
