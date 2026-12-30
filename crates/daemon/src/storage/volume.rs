//! Local storage boundaries shared by runtime admission and offline maintenance.

use std::io;
use std::path::Path;

#[cfg(unix)]
fn native_path(path: &Path) -> io::Result<std::ffi::CString> {
    use std::os::unix::ffi::OsStrExt;
    std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid volume path"))
}

#[cfg(unix)]
fn bytes(blocks: u64, unit: u64) -> io::Result<u64> {
    blocks
        .checked_mul(unit)
        .filter(|_| unit > 0)
        .ok_or_else(|| io::Error::other("cannot determine available filesystem space"))
}

/// Return bytes available to the calling account on the volume containing this path.
#[cfg(unix)]
pub fn available_bytes(path: &Path) -> io::Result<u64> {
    let path = native_path(path)?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: path is NUL-terminated and stat is writable for the duration of the call.
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful call above initialized stat.
    let stat = unsafe { stat.assume_init() };
    // f_bavail counts fundamental blocks, not the preferred I/O block size.
    bytes(stat.f_bavail, stat.f_frsize)
}

/// Permit known local Linux filesystems. Unknown, network and userspace filesystems
/// cannot establish the locking and shared-memory contract for a WAL database.
#[cfg(target_os = "linux")]
pub fn require_local(path: &Path) -> io::Result<()> {
    let path = native_path(path)?;
    let mut stat = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: the C string and output buffer remain valid throughout statfs.
    if unsafe { libc::statfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: statfs returned success. Use the low 32 bits of the filesystem magic.
    let kind = unsafe { stat.assume_init() }.f_type as u32;
    // Linux UAPI magic values for ext2/3/4, XFS, Btrfs, ZFS, F2FS, tmpfs and overlayfs.
    match kind {
        0xef53 | 0x5846_5342 | 0x9123_683e | 0x2fc1_2fc1 | 0xf2f5_2010 | 0x0102_1994
        | 0x794c_7630 => Ok(()),
        _ => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "the database requires a supported local filesystem",
        )),
    }
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn require_local(_: &Path) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "local WAL storage is supported on Linux and Windows",
    ))
}

#[cfg(windows)]
fn wide(path: &Path) -> io::Result<Vec<u16>> {
    use std::os::windows::ffi::OsStrExt;
    let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid volume path",
        ));
    }
    name.push(0);
    Ok(name)
}

/// Return free space for this account, respecting volume quotas.
#[cfg(windows)]
pub fn available_bytes(path: &Path) -> io::Result<u64> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;

    let name = wide(path)?;
    let mut available = 0;
    // SAFETY: name is terminated and the only non-null output is writable.
    if unsafe { GetDiskFreeSpaceExW(name.as_ptr(), &mut available, null_mut(), null_mut()) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(available)
}

/// Resolve the actual volume root. A drive letter alone does not rule out
/// a network mapping or a differently mounted volume below the root.
#[cfg(windows)]
pub fn require_local(path: &Path) -> io::Result<()> {
    use std::path::{Component, Prefix};
    use std::ptr::null_mut;
    use windows_sys::Win32::Storage::FileSystem::{
        GetDriveTypeW, GetVolumeInformationW, GetVolumePathNameW,
    };

    const DRIVE_FIXED: u32 = 3;
    let local = matches!(path.components().next(), Some(Component::Prefix(p))
        if matches!(p.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)));
    if !path.is_absolute() || !local {
        return Err(io::Error::other("the database requires a local drive path"));
    }
    let name = wide(path)?;
    let mut root = vec![0u16; 32768];
    let mut filesystem = [0u16; 32];
    // SAFETY: name is NUL-terminated, each out buffer has the advertised
    // capacity and the root is read only after a successful lookup.
    let supported = unsafe {
        GetVolumePathNameW(name.as_ptr(), root.as_mut_ptr(), root.len() as u32) != 0
            && GetDriveTypeW(root.as_ptr()) == DRIVE_FIXED
            && GetVolumeInformationW(
                root.as_ptr(),
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                null_mut(),
                filesystem.as_mut_ptr(),
                filesystem.len() as u32,
            ) != 0
            && filesystem.starts_with(&[78, 84, 70, 83, 0])
    };
    if !supported {
        return Err(io::Error::other("expected a local fixed NTFS volume"));
    }
    Ok(())
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn available_space_uses_fundamental_units() {
        assert_eq!(bytes(10, 512).unwrap(), 5120);
        assert!(bytes(10, 0).is_err());
        assert!(bytes(u64::MAX, 4096).is_err());
        assert!(available_bytes(Path::new(".")).is_ok());
    }
}
