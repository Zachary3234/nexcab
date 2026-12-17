//! Owned Windows handle wrapper that releases its kernel object on drop.

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};

/// Owned Windows handle that closes itself on drop.
pub(super) struct OwnedHandle(pub(super) HANDLE);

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
