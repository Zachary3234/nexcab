use std::{
    ffi::{OsString, c_void},
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    ptr,
};

use windows_sys::Win32::{
    Foundation::HANDLE,
    Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
        INVALID_HANDLE_VALUE, LocalFree,
    },
    Globalization::{CSTR_EQUAL, CompareStringOrdinal},
    Security::{
        ACCESS_ALLOWED_ACE, ACE_HEADER, ACL,
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetSecurityInfo, SDDL_REVISION_1, SE_FILE_OBJECT,
        },
        DACL_SECURITY_INFORMATION, GetAce, GetTokenInformation, LookupAccountNameW,
        OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
        TOKEN_INFORMATION_CLASS, TOKEN_OWNER, TOKEN_QUERY, TOKEN_USER, TokenOwner, TokenUser,
    },
    Storage::FileSystem::{
        BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, CreateFileW, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
        GetDiskFreeSpaceExW, GetDriveTypeW, GetFileAttributesW, GetFileInformationByHandle,
        GetFinalPathNameByHandleW, GetFullPathNameW, GetVolumeInformationW,
        INVALID_FILE_ATTRIBUTES, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        OPEN_EXISTING, READ_CONTROL,
    },
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

use super::*;

const ALL_SHARE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
const MAX_PATH_UNITS: u32 = 32768;
const DRIVE_FIXED: u32 = 3;
const SYSTEM: &str = "S-1-5-18";
const ADMINISTRATORS: &str = "S-1-5-32-544";
const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
const ANCESTOR_WRITE_MASK: u32 = 0x120D_0040;

pub(super) fn wide(value: &OsStr) -> Vec<u16> {
    value.encode_wide().chain([0]).collect()
}

pub(super) fn same_name(left: &[u16], right: &[u16]) -> bool {
    let (Ok(left_size), Ok(right_size)) = (i32::try_from(left.len()), i32::try_from(right.len()))
    else {
        return false;
    };
    // SAFETY: the buffers are valid for their specified lengths.
    (unsafe { CompareStringOrdinal(left.as_ptr(), left_size, right.as_ptr(), right_size, 1) })
        == CSTR_EQUAL
}

pub(super) fn same_path(left: &OsStr, right: &OsStr) -> bool {
    let left: Vec<_> = left.encode_wide().collect();
    let right: Vec<_> = right.encode_wide().collect();
    same_name(&left, &right)
}

pub(super) fn open_object(
    path: &Path,
    access: u32,
    share: u32,
    disposition: u32,
    flags: u32,
) -> io::Result<File> {
    let path = wide(path.as_os_str());
    // SAFETY: the path is NUL-terminated. The returned handle is not inherited.
    let handle = unsafe {
        CreateFileW(
            path.as_ptr(),
            access,
            share,
            ptr::null(),
            disposition,
            flags,
            ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful call returns a uniquely owned file handle.
    Ok(unsafe { File::from_raw_handle(handle) })
}

pub(super) fn file_info(file: &File, expected: &Path) -> io::Result<BY_HANDLE_FILE_INFORMATION> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let mut resolved = vec![0; MAX_PATH_UNITS as usize];
    // SAFETY: both buffers are writable and the file handle remains live.
    let length = unsafe {
        if GetFileInformationByHandle(file.as_raw_handle(), &mut info) == 0 {
            return Err(io::Error::last_os_error());
        }
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            resolved.as_mut_ptr(),
            MAX_PATH_UNITS,
            0,
        )
    };
    let expected_name: Vec<_> = expected.as_os_str().encode_wide().collect();
    let prefix: Vec<_> = r"\\?\".encode_utf16().collect();
    if info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other(format!(
            "reparse point in Windows path: {}",
            expected.display()
        )));
    }
    if length < prefix.len() as u32
        || length >= MAX_PATH_UNITS
        || !resolved.starts_with(&prefix)
        || !same_name(&resolved[prefix.len()..length as usize], &expected_name)
    {
        return Err(io::Error::other(format!(
            "Windows alias path is rejected: {}",
            expected.display()
        )));
    }
    Ok(info)
}

fn unsafe_component(part: &str) -> bool {
    part.is_empty()
        || part.ends_with([' ', '.'])
        || part.chars().any(|ch| ch < ' ' || "<>:\"|?*".contains(ch))
        || {
            let stem = part
                .split('.')
                .next()
                .unwrap_or_default()
                .trim_end_matches(' ');
            let stem = stem.to_ascii_uppercase();
            matches!(
                stem.as_str(),
                "NUL" | "CON" | "PRN" | "AUX" | "CONIN$" | "CONOUT$"
            ) || stem
                .strip_prefix("COM")
                .or_else(|| stem.strip_prefix("LPT"))
                .is_some_and(|suffix| {
                    matches!(
                        suffix,
                        "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
                    )
                })
        }
}

fn absolute(path: &Path) -> io::Result<PathBuf> {
    let invalid = || io::Error::other(format!("unsafe Windows path: {}", path.display()));
    let text = path.as_os_str().to_string_lossy();
    let bytes = text.as_bytes();
    let separator = |byte| matches!(byte, b'/' | b'\\');
    let drive = bytes.first().is_some_and(u8::is_ascii_alphabetic) && bytes.get(1) == Some(&b':');
    if text.trim().is_empty()
        || text.chars().any(|ch| ch < ' ')
        || (bytes.len() >= 2 && separator(bytes[0]) && separator(bytes[1]))
        || (drive && !bytes.get(2).copied().is_some_and(separator))
        || text[if drive { 2 } else { 0 }..]
            .split(['/', '\\'])
            .any(|part| !matches!(part, "" | "." | "..") && unsafe_component(part))
    {
        return Err(invalid());
    }
    let mut input = wide(path.as_os_str());
    for unit in &mut input {
        if *unit == u16::from(b'/') {
            *unit = u16::from(b'\\');
        }
    }
    let mut output = vec![0; MAX_PATH_UNITS as usize];
    // SAFETY: input is NUL-terminated and output contains MAX_PATH_UNITS elements.
    let len = unsafe {
        GetFullPathNameW(
            input.as_ptr(),
            MAX_PATH_UNITS,
            output.as_mut_ptr(),
            ptr::null_mut(),
        )
    };
    if len == 0 || len >= MAX_PATH_UNITS {
        return Err(io::Error::last_os_error());
    }
    let mut output = &output[..len as usize];
    let backslash = u16::from(b'\\');
    while output.len() > 3 && output.last() == Some(&backslash) {
        output = &output[..output.len() - 1];
    }
    if output.len() < 3
        || !matches!(output[0], 65..=90 | 97..=122)
        || output[1] != u16::from(b':')
        || output[2] != backslash
        || (output.len() > 3
            && output[3..]
                .split(|ch| *ch == backslash)
                .any(|part| unsafe_component(&String::from_utf16_lossy(part))))
    {
        return Err(invalid());
    }
    Ok(PathBuf::from(OsString::from_wide(output)))
}

fn check_volume(path: &Path) -> io::Result<()> {
    let mut filesystem = [0u16; 32];
    let root = path
        .ancestors()
        .last()
        .ok_or_else(|| io::Error::other("Windows path has no volume root"))?;
    let name = wide(root.as_os_str());
    // SAFETY: root is NUL-terminated and filesystem has the advertised length.
    let local_ntfs = unsafe {
        GetDriveTypeW(name.as_ptr()) == DRIVE_FIXED
            && GetVolumeInformationW(
                name.as_ptr(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                filesystem.as_mut_ptr(),
                filesystem.len() as u32,
            ) != 0
            && filesystem.starts_with(&[b'N' as u16, b'T' as u16, b'F' as u16, b'S' as u16, 0])
    };
    if !local_ntfs {
        return Err(io::Error::other(format!(
            "expected a local NTFS volume: {}",
            path.display()
        )));
    }
    Ok(())
}

fn inspect_path(path: &Path, inspect_acl: bool) -> io::Result<Option<File>> {
    let wide_path = wide(path.as_os_str());
    // SAFETY: path is NUL-terminated and live for the call.
    let attributes = unsafe { GetFileAttributesW(wide_path.as_ptr()) };
    if attributes == INVALID_FILE_ATTRIBUTES {
        let error = io::Error::last_os_error();
        if error.raw_os_error().is_some_and(|code| {
            code == ERROR_FILE_NOT_FOUND as i32 || code == ERROR_PATH_NOT_FOUND as i32
        }) {
            return Ok(None);
        }
        return Err(error);
    }
    if attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(io::Error::other(format!(
            "reparse point in Windows path: {}",
            path.display()
        )));
    }
    let access = FILE_READ_ATTRIBUTES | if inspect_acl { READ_CONTROL } else { 0 };
    let file = open_object(
        path,
        access,
        ALL_SHARE,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
    )?;
    let current = file_info(&file, path)?;
    if current.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != attributes & FILE_ATTRIBUTE_DIRECTORY
    {
        return Err(io::Error::other(
            "the Windows path changed while being inspected",
        ));
    }
    Ok(Some(file))
}

fn canonical(path: &Path, check_acl: bool) -> io::Result<PathBuf> {
    let full = absolute(path)?;
    if full.parent().is_none() {
        return Err(io::Error::other(format!(
            "Windows volume root cannot be used as an installation path: {}",
            path.display()
        )));
    }
    check_volume(&full)?;
    let sid = check_acl.then(current_sid).transpose()?;
    for ancestor in full.ancestors() {
        let Some(file) = inspect_path(ancestor, false)? else {
            continue;
        };
        if let Some(sid) = &sid
            && file.metadata()?.is_dir()
        {
            let file = inspect_path(ancestor, true)?.ok_or_else(|| {
                io::Error::other("Windows directory disappeared during validation")
            })?;
            verify_acl(&file, sid, true)?;
        }
    }
    Ok(full)
}

pub(in crate::maintenance) fn canonical_windows(path: &Path) -> Result<PathBuf> {
    canonical(path, false).map_err(|error| rejected(format!("{}: {error}", path.display())))
}

pub(in crate::maintenance) fn check_ancestors(path: &Path) -> Result<()> {
    canonical(path, true).map(|_| ()).map_err(|error| {
        rejected(format!(
            "unsafe Windows ancestor for {}: {error}",
            path.display()
        ))
    })
}

struct LocalMemory(*mut c_void);

impl Drop for LocalMemory {
    fn drop(&mut self) {
        // SAFETY: Win32 allocated this memory with LocalAlloc.
        unsafe { LocalFree(self.0) };
    }
}

fn sid_text(sid: PSID) -> io::Result<String> {
    let mut name = ptr::null_mut();
    // SAFETY: sid points into a live token or security descriptor.
    if sid.is_null() || unsafe { ConvertSidToStringSidW(sid, &mut name) } == 0 {
        return Err(io::Error::other("cannot read Windows security identifier"));
    }
    let _name = LocalMemory(name.cast());
    // SAFETY: ConvertSidToStringSidW returns a NUL-terminated string.
    let len = (0..)
        .find(|index| unsafe { *name.add(*index) == 0 })
        .unwrap();
    Ok(String::from_utf16_lossy(unsafe {
        std::slice::from_raw_parts(name, len)
    }))
}

fn token_sid(kind: TOKEN_INFORMATION_CLASS) -> io::Result<String> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: token points to valid storage for the returned handle.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: OpenProcessToken returned an owned handle.
    let token = unsafe { OwnedHandle::from_raw_handle(token) };
    let mut needed = 0;
    // SAFETY: a zero-length request only writes the required size.
    unsafe { GetTokenInformation(token.as_raw_handle(), kind, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        return Err(io::Error::last_os_error());
    }
    let mut buffer = vec![0usize; (needed as usize).div_ceil(size_of::<usize>())];
    // SAFETY: buffer is pointer-aligned and holds at least needed bytes.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            kind,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: GetTokenInformation initialized the requested structure and SID.
    let sid = unsafe {
        if kind == TokenOwner {
            (*buffer.as_ptr().cast::<TOKEN_OWNER>()).Owner
        } else {
            (*buffer.as_ptr().cast::<TOKEN_USER>()).User.Sid
        }
    };
    sid_text(sid)
}

fn current_sid() -> io::Result<String> {
    token_sid(TokenUser)
}

pub(super) fn account_is_current(account: &[u16]) -> io::Result<bool> {
    let account: Vec<_> = account.iter().copied().chain([0]).collect();
    let mut sid_len = 0;
    let mut domain_len = 0;
    let mut kind = 0;
    // SAFETY: zero-sized buffers request the required lengths.
    unsafe {
        LookupAccountNameW(
            ptr::null(),
            account.as_ptr(),
            ptr::null_mut(),
            &mut sid_len,
            ptr::null_mut(),
            &mut domain_len,
            &mut kind,
        );
    }
    let size_error = io::Error::last_os_error();
    if size_error.raw_os_error() != Some(ERROR_INSUFFICIENT_BUFFER as i32) || sid_len == 0 {
        return Err(size_error);
    }
    let mut sid = vec![0usize; (sid_len as usize).div_ceil(size_of::<usize>())];
    let mut domain = vec![0u16; domain_len as usize];
    // SAFETY: both output buffers hold the requested lengths.
    if unsafe {
        LookupAccountNameW(
            ptr::null(),
            account.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_len,
            domain.as_mut_ptr(),
            &mut domain_len,
            &mut kind,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(sid_text(sid.as_mut_ptr().cast())? == current_sid()?)
}

fn verify_acl(file: &File, user: &str, ancestor: bool) -> io::Result<()> {
    let mut owner: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: GetSecurityInfo fills the provided pointers from the open handle.
    let code = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut descriptor,
        )
    };
    let _descriptor = LocalMemory(descriptor);
    if code != ERROR_SUCCESS {
        return Err(io::Error::from_raw_os_error(code as i32));
    }
    let invalid = || io::Error::other("untrusted Windows owner or ACL");
    if dacl.is_null() || owner.is_null() {
        return Err(invalid());
    }
    let owner = sid_text(owner)?;
    if owner != user {
        let trusted_owner = if ancestor {
            matches!(owner.as_str(), SYSTEM | ADMINISTRATORS | TRUSTED_INSTALLER)
        } else {
            owner == ADMINISTRATORS && owner == token_sid(TokenOwner)?
        };
        if !trusted_owner {
            return Err(invalid());
        }
    }
    let mut has_owner_grant = false;
    // SAFETY: dacl and ACE pointers stay valid while their descriptor is held.
    for index in 0..u32::from(unsafe { (*dacl).AceCount }) {
        let mut entry: *mut c_void = ptr::null_mut();
        if unsafe { GetAce(dacl, index, &mut entry) } == 0 {
            return Err(invalid());
        }
        let header = unsafe { &*entry.cast::<ACE_HEADER>() };
        if header.AceType > 1 {
            return Err(io::Error::other("unsupported Windows ACL entry"));
        }
        if header.AceType != 0 {
            continue;
        }
        let allow = unsafe { &*entry.cast::<ACCESS_ALLOWED_ACE>() };
        let sid = sid_text(ptr::addr_of!(allow.SidStart).cast_mut().cast())?;
        let trusted = sid == user || matches!(sid.as_str(), SYSTEM | ADMINISTRATORS);
        let inherit_only = header.AceFlags & 8 != 0;
        if !trusted && (!ancestor || (!inherit_only && allow.Mask & ANCESTOR_WRITE_MASK != 0)) {
            return Err(invalid());
        }
        has_owner_grant |= sid == user && !inherit_only && allow.Mask != 0;
    }
    if !ancestor && !has_owner_grant {
        return Err(io::Error::other("missing ACL owner access"));
    }
    Ok(())
}

fn private_mode(path: &Path, create: bool) -> io::Result<&'static str> {
    let path = canonical(path, create)?;
    let user = current_sid()?;
    if create {
        let sddl = wide(OsStr::new(&format!("O:{user}D:P(A;OICI;GA;;;{user})")));
        let mut descriptor = ptr::null_mut();
        // SAFETY: sddl is NUL-terminated and descriptor is writable.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        let descriptor = LocalMemory(descriptor);
        let attributes = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: descriptor.0,
            bInheritHandle: 0,
        };
        let name = wide(path.as_os_str());
        // SAFETY: both path and security descriptor remain valid for creation.
        if unsafe { CreateDirectoryW(name.as_ptr(), &attributes) } == 0 {
            return Err(io::Error::last_os_error());
        }
        canonical(&path, true)?;
    }
    let file = inspect_path(&path, true)?.ok_or_else(|| {
        io::Error::new(io::ErrorKind::NotFound, "private Windows object is missing")
    })?;
    verify_acl(&file, &user, false)?;
    let meta = file.metadata()?;
    if meta.is_dir() {
        Ok("0700")
    } else if meta.is_file() {
        Ok("0600")
    } else {
        Err(io::Error::other(
            "expected a regular Windows file or directory",
        ))
    }
}

pub(in crate::maintenance) fn windows_mode(path: &Path, create: bool) -> Result<String> {
    private_mode(path, create)
        .map(str::to_owned)
        .map_err(|error| {
            rejected(format!(
                "cannot verify private Windows ACL for {}: {error}",
                path.display()
            ))
        })
}

pub(in crate::maintenance) fn rename_windows(
    source: &Path,
    destination: &Path,
    replace: bool,
) -> Result<()> {
    let source = canonical_windows(source)?;
    let destination = canonical_windows(destination)?;
    let from = wide(source.as_os_str());
    let to = wide(destination.as_os_str());
    let flags = MOVEFILE_WRITE_THROUGH
        | if replace {
            MOVEFILE_REPLACE_EXISTING
        } else {
            0
        };
    // SAFETY: both paths are NUL-terminated. COPY_ALLOWED is deliberately absent.
    if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), flags) } == 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(())
}

pub(in crate::maintenance) fn root_id(path: &Path) -> Result<(u32, u32, u32)> {
    let path = canonical_windows(path)?;
    let invalid = || {
        rejected(format!(
            "unsafe or missing restore directory: {}",
            path.display()
        ))
    };
    let directory = inspect_path(&path, false)?.ok_or_else(invalid)?;
    let info = file_info(&directory, &path)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err(invalid());
    }
    Ok((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
}

pub(in crate::maintenance) fn space_windows(path: &Path) -> Result<(u64, u64)> {
    let path = absolute(path)?;
    check_volume(&path)?;
    let file = inspect_path(&path, false)?
        .ok_or_else(|| rejected(format!("cannot inspect the volume for {}", path.display())))?;
    let info = file_info(&file, &path)?;
    let name = wide(path.as_os_str());
    let mut available = 0;
    // SAFETY: name is NUL-terminated and available is writable.
    if unsafe {
        GetDiskFreeSpaceExW(
            name.as_ptr(),
            &mut available,
            ptr::null_mut(),
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(rejected(format!(
            "cannot determine the available filesystem space for {}: {}",
            path.display(),
            io::Error::last_os_error()
        )));
    }
    Ok((u64::from(info.dwVolumeSerialNumber), available))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_path_components_reject_devices_streams_and_alias_padding() {
        for name in [
            "nul.log",
            "COM¹.txt",
            "file:stream",
            "file.",
            "file ",
            "CONIN$",
        ] {
            assert!(unsafe_component(name), "{name}");
        }
        assert!(!unsafe_component("nexcab-install"));
        assert!(!unsafe_component("administrator.txt"));
    }
}
