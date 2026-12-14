//! Windows named pipe implementation of the local administration IPC.
//!
//! Security properties:
//! - the pipe is created with `PIPE_REJECT_REMOTE_CLIENTS`, so remote clients
//!   are rejected by the kernel and the administration plane stays local;
//! - the pipe is created with an explicit protected DACL that grants access
//!   only to the current user's SID (`D:P(A;;GA;;;<current user SID>)`), so
//!   other users on the same machine are denied instead of depending on the
//!   default token security descriptor;
//! - the first instance is created with `FILE_FLAG_FIRST_PIPE_INSTANCE`, so an
//!   already existing pipe of the same name is reported as `EndpointInUse`
//!   instead of silently sharing another server's endpoint;
//! - named pipe objects disappear when their last handle is closed, so there is
//!   no endpoint file left behind after a restart.

use std::io::{self, Read, Write};
use std::ptr;
use std::sync::Mutex;

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, ERROR_BROKEN_PIPE, ERROR_FILE_NOT_FOUND, ERROR_NO_DATA,
    ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE,
    HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FlushFileBuffers, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
    WaitNamedPipeW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

use super::{AdminEndpoint, IpcError};

const PIPE_NAME_PREFIX: &str = r"\\.\pipe\";
/// Time to wait for a free pipe instance before reporting the endpoint as busy.
const PIPE_BUSY_WAIT_MS: u32 = 1_000;
const PIPE_BUFFER_BYTES: u32 = 4_096;

/// Owned Windows handle that closes itself on drop.
struct OwnedHandle(HANDLE);

impl std::fmt::Debug for OwnedHandle {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_tuple("OwnedHandle").field(&self.0).finish()
    }
}

// The handle is an owned kernel object; moving it between threads is safe, and
// safe methods require `&mut IpcStream` for reads and writes.
unsafe impl Send for OwnedHandle {}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

/// Listening endpoint for the local administration plane.
#[derive(Debug)]
pub struct IpcListener {
    endpoint: AdminEndpoint,
    name: Vec<u16>,
    pending: Mutex<Option<OwnedHandle>>,
}

impl IpcListener {
    /// Claims the named pipe and prepares the first server instance.
    pub fn bind(endpoint: &AdminEndpoint) -> Result<Self, IpcError> {
        let name = wide_pipe_name(endpoint)?;
        let first_instance =
            create_pipe_instance(&name, true).map_err(|error| match last_error_code(&error) {
                Some(ERROR_ACCESS_DENIED) => IpcError::EndpointInUse,
                _ => IpcError::Io(error),
            })?;
        Ok(Self {
            endpoint: endpoint.clone(),
            name,
            pending: Mutex::new(Some(first_instance)),
        })
    }

    /// Returns the endpoint this listener is bound to.
    pub fn endpoint(&self) -> &AdminEndpoint {
        &self.endpoint
    }

    /// Waits for one local client connection.
    pub fn accept(&self) -> Result<IpcStream, IpcError> {
        let handle = {
            let mut pending = self
                .pending
                .lock()
                .expect("admin listener pending instance lock poisoned");
            match pending.take() {
                Some(handle) => handle,
                None => create_pipe_instance(&self.name, false).map_err(IpcError::Io)?,
            }
        };
        let connected = unsafe { ConnectNamedPipe(handle.0, ptr::null_mut()) };
        if connected == 0 {
            let error = io::Error::last_os_error();
            if last_error_code(&error) != Some(ERROR_PIPE_CONNECTED) {
                return Err(IpcError::Io(error));
            }
        }
        Ok(IpcStream {
            handle,
            is_server: true,
        })
    }
}

/// Connected local administration stream.
#[derive(Debug)]
pub struct IpcStream {
    handle: OwnedHandle,
    is_server: bool,
}

impl IpcStream {
    /// Connects to a local administration named pipe.
    pub fn connect(endpoint: &AdminEndpoint) -> Result<Self, IpcError> {
        let name = wide_pipe_name(endpoint)?;
        let mut waited_for_instance = false;
        loop {
            let handle = unsafe {
                CreateFileW(
                    name.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    0,
                    ptr::null_mut(),
                )
            };
            if handle != INVALID_HANDLE_VALUE {
                return Ok(Self {
                    handle: OwnedHandle(handle),
                    is_server: false,
                });
            }
            let error = io::Error::last_os_error();
            match last_error_code(&error) {
                Some(ERROR_FILE_NOT_FOUND) => return Err(IpcError::NotRunning),
                Some(ERROR_ACCESS_DENIED) => return Err(IpcError::AccessDenied),
                Some(ERROR_PIPE_BUSY) if !waited_for_instance => {
                    waited_for_instance = true;
                    let waited = unsafe { WaitNamedPipeW(name.as_ptr(), PIPE_BUSY_WAIT_MS) };
                    if waited == 0 {
                        return Err(IpcError::Busy);
                    }
                }
                Some(ERROR_PIPE_BUSY) => return Err(IpcError::Busy),
                _ => return Err(IpcError::Io(error)),
            }
        }
    }
}

impl Drop for IpcStream {
    fn drop(&mut self) {
        if self.is_server {
            unsafe {
                FlushFileBuffers(self.handle.0);
                DisconnectNamedPipe(self.handle.0);
            }
        }
    }
}

impl Read for IpcStream {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let length = u32::try_from(buffer.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "read buffer exceeds u32 length",
            )
        })?;
        let mut read = 0u32;
        let succeeded = unsafe {
            ReadFile(
                self.handle.0,
                buffer.as_mut_ptr(),
                length,
                &mut read,
                ptr::null_mut(),
            )
        };
        if succeeded == 0 {
            let error = io::Error::last_os_error();
            if matches!(
                last_error_code(&error),
                Some(ERROR_BROKEN_PIPE) | Some(ERROR_PIPE_NOT_CONNECTED)
            ) {
                return Ok(0);
            }
            return Err(error);
        }
        Ok(read as usize)
    }
}

impl Write for IpcStream {
    fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
        let length = u32::try_from(buffer.len()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "write buffer exceeds u32 length",
            )
        })?;
        let mut written = 0u32;
        let succeeded = unsafe {
            WriteFile(
                self.handle.0,
                buffer.as_ptr(),
                length,
                &mut written,
                ptr::null_mut(),
            )
        };
        if succeeded == 0 {
            let error = io::Error::last_os_error();
            if matches!(
                last_error_code(&error),
                Some(ERROR_BROKEN_PIPE) | Some(ERROR_NO_DATA) | Some(ERROR_PIPE_NOT_CONNECTED)
            ) {
                return Err(io::Error::new(io::ErrorKind::BrokenPipe, error));
            }
            return Err(error);
        }
        Ok(written as usize)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn wide_pipe_name(endpoint: &AdminEndpoint) -> Result<Vec<u16>, IpcError> {
    let pipe_path = endpoint.as_pipe_path();
    let Some(name) = pipe_path.strip_prefix(PIPE_NAME_PREFIX) else {
        return Err(IpcError::InvalidEndpoint(format!(
            "named pipe path must start with {PIPE_NAME_PREFIX}: {pipe_path}"
        )));
    };
    if name.is_empty() {
        return Err(IpcError::InvalidEndpoint(
            "named pipe name must not be empty".to_owned(),
        ));
    }
    let mut wide: Vec<u16> = pipe_path.encode_utf16().collect();
    wide.push(0);
    Ok(wide)
}

fn create_pipe_instance(name: &[u16], first_instance: bool) -> io::Result<OwnedHandle> {
    let mut open_mode = PIPE_ACCESS_DUPLEX;
    if first_instance {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let pipe_mode = PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    let descriptor = current_user_security_descriptor()?;
    let attributes = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>())
            .expect("SECURITY_ATTRIBUTES size fits in u32"),
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    let handle = unsafe {
        CreateNamedPipeW(
            name.as_ptr(),
            open_mode,
            pipe_mode,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            &attributes,
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        Err(io::Error::last_os_error())
    } else {
        Ok(OwnedHandle(handle))
    }
}

/// Owned self-relative security descriptor allocated by the Windows API.
struct OwnedSecurityDescriptor(PSECURITY_DESCRIPTOR);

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
fn current_user_security_descriptor() -> io::Result<OwnedSecurityDescriptor> {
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

fn last_error_code(error: &io::Error) -> Option<u32> {
    error.raw_os_error().map(|code| code as u32)
}
