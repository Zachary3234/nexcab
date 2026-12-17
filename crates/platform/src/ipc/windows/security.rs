//! Current-user security descriptor construction for named pipe ACLs.

use std::io;
use std::ptr;

use windows_sys::Win32::Foundation::{HANDLE, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, TOKEN_QUERY, TOKEN_USER, TokenUser,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::handle::OwnedHandle;

/// Owned self-relative security descriptor allocated by the Windows API.
pub(super) struct OwnedSecurityDescriptor(pub(super) PSECURITY_DESCRIPTOR);

impl Drop for OwnedSecurityDescriptor {
    fn drop(&mut self) {
        // SAFETY: the descriptor was allocated by ConvertStringSecurityDescriptor...
        // and is released exactly once here.
        unsafe {
            LocalFree(self.0);
        }
    }
}

/// Builds a security descriptor whose protected DACL grants the current user full access.
///
/// The descriptor grants access only to the effective user of the daemon
/// process and does not inherit entries from the default token descriptor.
pub(super) fn current_user_security_descriptor() -> io::Result<OwnedSecurityDescriptor> {
    let sid_string = current_user_sid_string()?;
    let mut sddl: Vec<u16> = "D:P(A;;GA;;;".encode_utf16().collect();
    sddl.extend(sid_string);
    sddl.push(u16::from(b')'));
    sddl.push(0);
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let converted = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut descriptor,
            ptr::null_mut(),
        )
    };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(OwnedSecurityDescriptor(descriptor))
}

/// Returns the current process token user SID as an owned UTF-16 string.
fn current_user_sid_string() -> io::Result<Vec<u16>> {
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: `GetCurrentProcess` returns a pseudo handle and the token pointer is valid for writing.
    let opened = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) };
    if opened == 0 {
        return Err(io::Error::last_os_error());
    }
    let token = OwnedHandle(token);

    let mut needed: u32 = 0;
    // SAFETY: a null buffer with length zero asks for the required buffer size.
    let sized = unsafe { GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        if sized == 0 {
            return Err(io::Error::last_os_error());
        }
        return Err(io::Error::other("token user information size is zero"));
    }
    // Allocate pointer-sized words so the buffer is aligned for TOKEN_USER.
    let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
    let mut buffer = vec![0usize; words];
    // SAFETY: the buffer is `needed` bytes long and aligned for TOKEN_USER.
    let filled = unsafe {
        GetTokenInformation(
            token.0,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    };
    if filled == 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the token user structure starts at the beginning of the aligned buffer.
    let token_user = unsafe { &*(buffer.as_ptr().cast::<TOKEN_USER>()) };
    let mut raw_sid_string: *mut u16 = ptr::null_mut();
    // SAFETY: `token_user.User.Sid` points inside the buffer and `raw_sid_string` is writable.
    let converted = unsafe { ConvertSidToStringSidW(token_user.User.Sid, &mut raw_sid_string) };
    if converted == 0 {
        return Err(io::Error::last_os_error());
    }
    let sid_string = read_wide_string(raw_sid_string);
    // SAFETY: the string was allocated by ConvertSidToStringSidW and is freed once.
    unsafe {
        LocalFree(raw_sid_string.cast());
    }
    Ok(sid_string)
}

/// Copies a NUL-terminated wide string allocation into an owned vector without the terminator.
fn read_wide_string(pointer: *const u16) -> Vec<u16> {
    let mut length = 0usize;
    // SAFETY: the caller guarantees `pointer` is a valid NUL-terminated UTF-16 string.
    unsafe {
        while *pointer.add(length) != 0 {
            length += 1;
        }
        std::slice::from_raw_parts(pointer, length).to_vec()
    }
}
