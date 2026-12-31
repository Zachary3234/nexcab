//! Filesystem primitives shared by the journal, staging and restore paths.
use super::*;
use sha2::{Digest, Sha256};
use std::fs::{File, OpenOptions};
use std::io::Read as _;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

pub(super) fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(super) fn is_digest(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(super) fn file_sha(path: &Path) -> Result<String> {
    if !plain_file(path) {
        return Err(rejected(format!(
            "missing or unsafe file: {}",
            path.display()
        )));
    }
    hash_handle(&mut File::open(path)?)
}

fn hash_handle(file: &mut File) -> Result<String> {
    let mut chunk = [0_u8; 64 * 1024];
    let mut hasher = Sha256::new();
    loop {
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Reuse an outer handle for both observations. On Unix even closing a
/// second read-only descriptor could release SQLite's process-wide locks.
pub(super) fn managed_hash(path: &Path, file: &mut File) -> Result<String> {
    use std::io::Seek as _;
    #[cfg(unix)]
    let same_file = {
        use std::os::unix::fs::MetadataExt;
        let original = file.metadata()?;
        let current = fs::symlink_metadata(path)?;
        current.is_file() && original.dev() == current.dev() && original.ino() == current.ino()
    };
    #[cfg(windows)]
    let same_file = {
        use nexcab_platform::paths::windows_acl::{file_identity, opened_file_identity};
        file_identity(path)? == opened_file_identity(file)?
    };
    if !same_file {
        return Err(blocked("managed database file changed during inspection"));
    }
    file.rewind()?;
    hash_handle(file)
}

pub(super) fn exists(path: &Path) -> bool {
    !matches!(fs::symlink_metadata(path), Err(e) if e.kind()==io::ErrorKind::NotFound)
}

fn plain(path: &Path, dir: bool) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return false;
        }
    }
    if dir { meta.is_dir() } else { meta.is_file() }
}
pub(super) fn plain_file(path: &Path) -> bool {
    plain(path, false)
}
pub(super) fn plain_dir(path: &Path) -> bool {
    plain(path, true)
}

pub(super) fn tempdir(builder: &tempfile::Builder<'_, '_>) -> Result<tempfile::TempDir> {
    #[cfg(windows)]
    {
        let parent = service::temporary_root(&tempfile::env::temp_dir())?;
        Ok(builder.tempdir_in(parent)?)
    }
    #[cfg(unix)]
    {
        Ok(builder.tempdir()?)
    }
}

pub(super) fn private_mode(path: &Path) -> Result<String> {
    #[cfg(windows)]
    {
        service::windows_mode(path, false)
    }
    #[cfg(unix)]
    {
        Ok(format!(
            "{:04o}",
            fs::symlink_metadata(path)?.permissions().mode() & 0o7777
        ))
    }
}

pub(super) fn set_mode(path: &Path, bits: u32) -> Result<()> {
    #[cfg(unix)]
    fs::set_permissions(path, fs::Permissions::from_mode(bits))?;
    #[cfg(windows)]
    {
        let _ = bits;
        private_mode(path)?;
    }
    Ok(())
}

pub(super) fn new_file(path: &Path, bits: u32) -> Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(bits);
    let file = options
        .open(path)
        .map_err(|e| blocked(format!("cannot create {}: {e}", path.display())))?;
    set_mode(path, bits)?;
    Ok(file)
}

pub(super) fn create_private(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        fs::DirBuilder::new().mode(0o700).create(path)?;
        set_mode(path, 0o700)?;
    }
    #[cfg(windows)]
    {
        service::check_ancestors(path)?;
        if exists(path) {
            return Err(rejected(format!(
                "directory already exists: {}",
                path.display()
            )));
        }
        if service::windows_mode(path, true)? != "0700" {
            return Err(rejected("could not create a private directory"));
        }
        service::check_ancestors(path)?;
    }
    Ok(())
}

// Never change the mode of a caller-supplied parent (e.g. a shared backup root).
pub(super) fn ensure_parents(path: &Path) -> Result<()> {
    if exists(path) {
        if !plain_dir(path) {
            return Err(rejected(format!(
                "not a plain directory: {}",
                path.display()
            )));
        }
        return Ok(());
    }
    #[cfg(unix)]
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)?;
    #[cfg(windows)]
    {
        service::check_ancestors(path)?;
        fs::create_dir_all(path)?;
        service::check_ancestors(path)?;
    }
    Ok(())
}

pub(super) fn ensure_private(path: &Path) -> Result<()> {
    if !exists(path) {
        ensure_parents(parent(path)?)?;
        if let Err(e) = create_private(path)
            && !plain_dir(path)
        {
            return Err(e);
        }
    }
    if !plain_dir(path) {
        return Err(rejected(format!(
            "not a private directory: {}",
            path.display()
        )));
    }
    #[cfg(unix)]
    set_mode(path, 0o700)?;
    #[cfg(windows)]
    if private_mode(path)? != "0700" {
        return Err(rejected("not a private directory"));
    }
    Ok(())
}

pub(super) fn copy_file(src: &Path, dest: &Path) -> Result<()> {
    if !plain_file(src) {
        return Err(rejected(format!(
            "refusing to copy a missing or unsafe file: {}",
            src.display()
        )));
    }
    let mut input = File::open(src)?;
    let mut output = new_file(dest, 0o600)?;
    io::copy(&mut input, &mut output)?;
    #[cfg(unix)]
    output.set_permissions(input.metadata()?.permissions())?;
    output.sync_all()?;
    Ok(())
}

pub(super) fn walk_files(root: &Path) -> Result<Vec<String>> {
    let mut stack = vec![root.to_path_buf()];
    let mut names = Vec::new();
    while let Some(dir) = stack.pop() {
        if !plain_dir(&dir) {
            return Err(rejected(format!("invalid directory: {}", dir.display())));
        }
        for child in fs::read_dir(&dir)? {
            let path = child?.path();
            if plain_dir(&path) {
                stack.push(path);
            } else if plain_file(&path) {
                let rel = path
                    .strip_prefix(root)
                    .map_err(|_| rejected("invalid tree path"))?;
                let name = rel
                    .to_str()
                    .ok_or_else(|| rejected("file name is not UTF-8"))?;
                let name = name.replace(std::path::MAIN_SEPARATOR, "/");
                if !safe_relative(&name) {
                    return Err(rejected("unsafe relative path"));
                }
                names.push(name);
            } else {
                return Err(rejected(format!(
                    "tree contains a link or special file: {}",
                    path.display()
                )));
            }
        }
    }
    names.sort();
    Ok(names)
}

pub(super) fn file_map(root: &Path) -> Result<Value> {
    let mut files = json!({});
    for name in walk_files(root)? {
        files[&name] = json!(file_sha(&root.join(&name))?);
    }
    Ok(files)
}

pub(super) fn directory_size(root: &Path) -> Result<u64> {
    walk_files(root)?.into_iter().try_fold(0u64, |total, name| {
        total
            .checked_add(fs::metadata(root.join(name))?.len())
            .ok_or_else(|| rejected("directory size overflow"))
    })
}

pub(super) fn safe_relative(name: &str) -> bool {
    !name.contains(['\\', ':'])
        && !name.chars().any(char::is_control)
        && name.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

// Callers must synchronize the affected parent directories after a successful rename.
pub(super) fn rename_entry(source: &Path, dest: &Path, replace: bool) -> Result<()> {
    #[cfg(windows)]
    {
        service::rename_windows(source, dest, replace)?;
    }
    #[cfg(target_os = "linux")]
    {
        use std::ffi::CString;
        use std::os::unix::ffi::OsStrExt;
        if replace {
            fs::rename(source, dest)?;
        } else {
            let cpath = |p: &Path| {
                CString::new(p.as_os_str().as_bytes()).map_err(|_| rejected("invalid file name"))
            };
            let from = cpath(source)?;
            let to = cpath(dest)?;
            // SAFETY: both paths are NUL-terminated and alive for the duration of the call.
            let rc = unsafe {
                libc::renameat2(
                    libc::AT_FDCWD,
                    from.as_ptr(),
                    libc::AT_FDCWD,
                    to.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error().into());
            }
        }
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        if !replace {
            return Err(blocked(
                "atomic no-replace publication is unsupported on this platform",
            ));
        }
        fs::rename(source, dest)?;
    }
    Ok(())
}

pub(super) fn publish(source: &Path, dest: &Path, replace: bool) -> Result<()> {
    rename_entry(source, dest, replace)?;
    sync_dir(parent(dest)?)?;
    if source.parent() != dest.parent() {
        sync_dir(parent(source)?)?;
    }
    Ok(())
}

pub(super) fn sync_dir(path: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(path)?.sync_all()?;
    #[cfg(windows)]
    let _ = path; // Windows publication uses write-through rename.
    Ok(())
}

pub(super) fn atomic_json(path: &Path, value: &Value, exclusive: bool) -> Result<()> {
    let dir = parent(path)?;
    let temp = dir.join(format!(".nexcab-{}.tmp", opid()));
    let mut file = new_file(&temp, 0o600)?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    drop(file);
    publish(&temp, path, !exclusive)
}

pub(super) fn read_json(path: &Path) -> Result<Value> {
    if !plain_file(path) {
        return Err(rejected(format!(
            "missing or unsafe file: {}",
            path.display()
        )));
    }
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}

pub(super) fn db_info(path: &Path) -> Result<Value> {
    if !exists(path) {
        return Ok(json!({"exists":false}));
    }
    if !plain_file(path) {
        return Err(rejected("database is not a regular file"));
    }
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    let mut data = json!({"exists":true,"size":size});
    if size >= 100 {
        let mut bytes = [0u8; 100];
        file.read_exact(&mut bytes)?;
        data["magic_ok"] = json!(&bytes[..16] == b"SQLite format 3\0");
        data["write_version"] = json!(bytes[18]);
        data["read_version"] = json!(bytes[19]);
        data["user_version"] = json!(i32::from_be_bytes(bytes[60..64].try_into().unwrap()));
        data["application_id"] = json!(u32::from_be_bytes(bytes[68..72].try_into().unwrap()));
    }
    for suffix in SIDECARS {
        data[format!("sidecar_{}", &suffix[1..])] = json!(exists(&suffixed(path, suffix)));
    }
    Ok(data)
}
