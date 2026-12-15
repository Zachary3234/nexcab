//! Native Windows named-pipe semantics micro-probe for CAB-008-WIN-STOP.
//!
//! Verifies before product changes:
//! 1. one-shot overlapped instance: server writes a complete response and
//!    closes only its server handle; a normal client still reads every byte;
//! 2. stalled client: a pending overlapped write is cancelled via CancelIoEx
//!    and the server handle is released promptly without a flush thread;
//! 3. pending overlapped read cancellation for an incomplete frame;
//! 4. the same pipe name can be rebound immediately after the listener and
//!    client handles are closed.

use std::ffi::c_void;
use std::ptr;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_NOT_FOUND, ERROR_OPERATION_ABORTED,
    ERROR_PIPE_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    TokenUser,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, ReadFile, WriteFile,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcessToken, ResetEvent, WaitForSingleObject,
};

const PIPE_BUFFER_BYTES: u32 = 4_096;

struct OwnedHandle(HANDLE);

// The owned kernel handle is only moved between threads; reads require &mut.
unsafe impl Send for OwnedHandle {}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn last_error() -> u32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

fn wide(text: &str) -> Vec<u16> {
    let mut value: Vec<u16> = text.encode_utf16().collect();
    value.push(0);
    value
}

fn current_user_sid_string() -> Vec<u16> {
    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        assert_ne!(
            OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token),
            0
        );
        let token = OwnedHandle(token);
        let mut needed: u32 = 0;
        let _ = GetTokenInformation(token.0, TokenUser, ptr::null_mut(), 0, &mut needed);
        assert!(needed > 0);
        let words = (needed as usize).div_ceil(std::mem::size_of::<usize>());
        let mut buffer = vec![0usize; words];
        assert_ne!(
            GetTokenInformation(
                token.0,
                TokenUser,
                buffer.as_mut_ptr().cast(),
                needed,
                &mut needed,
            ),
            0
        );
        let token_user = &*(buffer.as_ptr().cast::<TOKEN_USER>());
        let mut raw: *mut u16 = ptr::null_mut();
        assert_ne!(ConvertSidToStringSidW(token_user.User.Sid, &mut raw), 0);
        let mut length = 0usize;
        while *raw.add(length) != 0 {
            length += 1;
        }
        let value = std::slice::from_raw_parts(raw, length).to_vec();
        LocalFree(raw.cast());
        value
    }
}

struct Descriptor(PSECURITY_DESCRIPTOR);

impl Drop for Descriptor {
    fn drop(&mut self) {
        unsafe {
            LocalFree(self.0);
        }
    }
}

fn security_attributes() -> (Descriptor, SECURITY_ATTRIBUTES) {
    let sid = current_user_sid_string();
    let mut sddl: Vec<u16> = "D:P(A;;GA;;;".encode_utf16().collect();
    sddl.extend(sid);
    sddl.push(u16::from(b')'));
    sddl.push(0);
    let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
    unsafe {
        assert_ne!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                ptr::null_mut(),
            ),
            0
        );
    }
    let owned = Descriptor(descriptor);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor,
        bInheritHandle: 0,
    };
    (owned, attributes)
}

fn create_instance(name: &[u16], first: bool) -> OwnedHandle {
    let mut open_mode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
    if first {
        open_mode |= FILE_FLAG_FIRST_PIPE_INSTANCE;
    }
    let pipe_mode =
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS;
    let (descriptor, attributes) = security_attributes();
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
    drop(descriptor);
    assert_ne!(handle, INVALID_HANDLE_VALUE, "CreateNamedPipeW failed");
    OwnedHandle(handle)
}

fn connect_client(name: &[u16]) -> OwnedHandle {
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
    assert_ne!(handle, INVALID_HANDLE_VALUE, "CreateFileW failed: {}", last_error());
    OwnedHandle(handle)
}

struct Event(HANDLE);

impl Event {
    fn new() -> Self {
        let handle = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        assert!(!handle.is_null());
        Self(handle)
    }
    fn reset(&self) {
        unsafe {
            ResetEvent(self.0);
        }
    }
}

impl Drop for Event {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn new_overlapped(event: &Event) -> Box<OVERLAPPED> {
    event.reset();
    let mut overlapped: Box<OVERLAPPED> = Box::new(unsafe { std::mem::zeroed() });
    overlapped.hEvent = event.0;
    overlapped
}

/// Waits for completion of an overlapped operation. Returns the final result
/// code (0 on success) and transferred byte count. The caller keeps the
/// handle, OVERLAPPED, event and buffer alive until this returns.
fn wait_completion(handle: HANDLE, overlapped: &mut OVERLAPPED, timeout_ms: u32) -> (u32, u32) {
    if timeout_ms != u32::MAX {
        let waited = unsafe { WaitForSingleObject(overlapped.hEvent, timeout_ms) };
        assert_eq!(waited, 0, "operation wait timed out");
    }
    let mut transferred: u32 = 0;
    let ok = unsafe { GetOverlappedResult(handle, overlapped, &mut transferred, 1) };
    if ok != 0 {
        (0, transferred)
    } else {
        (last_error(), transferred)
    }
}

/// Issues one overlapped operation. Returns `None` when the operation is
/// pending, or `Some(result_code)` when it completed synchronously.
fn start_operation(
    _handle: HANDLE,
    overlapped: &mut OVERLAPPED,
    issue: impl FnOnce(*mut OVERLAPPED) -> i32,
) -> Option<u32> {
    let ok = issue(overlapped as *mut OVERLAPPED);
    if ok != 0 {
        return Some(0);
    }
    let error = last_error();
    match error {
        ERROR_IO_PENDING => None,
        ERROR_PIPE_CONNECTED => Some(0),
        _ => Some(error),
    }
}

fn connect_server(handle: HANDLE, event: &Event) -> u32 {
    let overlapped = new_overlapped(event);
    let mut overlapped = overlapped;
    match start_operation(handle, &mut overlapped, |ptr| unsafe {
        ConnectNamedPipe(handle, ptr)
    }) {
        Some(code) => code,
        None => wait_completion(handle, &mut overlapped, 2_000).0,
    }
}

fn write_all_overlapped(handle: HANDLE, event: &Event, data: &[u8]) -> (u32, usize) {
    let mut offset = 0usize;
    while offset < data.len() {
        let mut overlapped = new_overlapped(event);
        let slice = &data[offset..];
        let mut immediate: u32 = 0;
        let start = start_operation(handle, &mut overlapped, |ptr| unsafe {
            WriteFile(
                handle,
                slice.as_ptr(),
                slice.len() as u32,
                &mut immediate,
                ptr,
            )
        });
        let (code, written) = match start {
            Some(code) => (code, immediate),
            None => wait_completion(handle, &mut overlapped, 2_000),
        };
        if code != 0 {
            return (code, offset);
        }
        assert!(written > 0, "write made no progress");
        offset += written as usize;
    }
    (0, offset)
}

fn case_complete_readback() -> String {
    let name = wide(r"\\.\pipe\nexcab-micro-complete-readback");
    let server = create_instance(&name, true);
    let event = Event::new();
    let client = connect_client(&name);
    let code = connect_server(server.0, &event);
    assert_eq!(code, 0, "server connect failed {code}");

    let payload: Vec<u8> = (0..40_000u32).map(|index| (index % 251) as u8).collect();
    let started = Instant::now();
    let expected = payload.clone();
    let reader = std::thread::spawn(move || {
        let mut received = Vec::new();
        loop {
            let mut chunk = [0u8; 4096];
            let mut read: u32 = 0;
            let ok = unsafe {
                ReadFile(
                    client.0,
                    chunk.as_mut_ptr(),
                    chunk.len() as u32,
                    &mut read,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                let error = last_error();
                assert!(
                    error == 109 || error == 233,
                    "unexpected client read error after server close: {error}"
                );
                break;
            }
            if read == 0 {
                break;
            }
            received.extend_from_slice(&chunk[..read as usize]);
        }
        drop(client);
        (received, expected)
    });
    let (write_code, written) = write_all_overlapped(server.0, &event, &payload);
    assert_eq!(write_code, 0, "write failed {write_code}");
    assert_eq!(written, payload.len(), "short write without retry");

    // Close only the server handle. No FlushFileBuffers, no DisconnectNamedPipe.
    drop(server);
    let (received, expected) = reader.join().expect("client reader thread");
    assert_eq!(
        received.len(),
        expected.len(),
        "normal client did not read complete response after server handle close"
    );
    assert_eq!(&received[..], &expected[..]);
    format!(
        "CASE complete_readback PASS bytes={} elapsed_ms={}",
        received.len(),
        started.elapsed().as_millis()
    )
}

fn case_stalled_write_cancel() -> String {
    let name = wide(r"\\.\pipe\nexcab-micro-stalled-write");
    let server = create_instance(&name, true);
    let event = Event::new();
    // Connect then keep the client open without reading.
    let _client = connect_client(&name);
    let code = connect_server(server.0, &event);
    assert_eq!(code, 0, "server connect failed {code}");

    let payload = vec![0x5au8; 256 * 1024];
    let mut overlapped = new_overlapped(&event);
    let pending = start_operation(server.0, &mut overlapped, |ptr| unsafe {
        WriteFile(
            server.0,
            payload.as_ptr(),
            payload.len() as u32,
            ptr::null_mut(),
            ptr,
        )
    });
    assert!(
        pending.is_none(),
        "large write must be pending while the client is stalled: {pending:?}"
    );
    std::thread::sleep(Duration::from_millis(50));
    let started = Instant::now();
    let cancel_ok = unsafe { CancelIoEx(server.0, &*overlapped as *const OVERLAPPED) };
    let cancel_error = if cancel_ok == 0 { last_error() } else { 0 };
    assert!(
        cancel_ok != 0,
        "CancelIoEx on pending write failed: {cancel_error}"
    );
    let (final_code, transferred) = wait_completion(server.0, &mut overlapped, 2_000);
    let elapsed = started.elapsed();
    assert!(
        final_code == ERROR_OPERATION_ABORTED || final_code == 0,
        "unexpected cancelled write result {final_code}"
    );
    // Keep the buffer alive until after completion, then release the server
    // handle directly without FlushFileBuffers/DisconnectNamedPipe.
    drop(overlapped);
    let close_started = Instant::now();
    drop(server);
    let close_elapsed = close_started.elapsed();
    assert!(
        elapsed < Duration::from_millis(1_000) && close_elapsed < Duration::from_millis(1_000),
        "stalled write release took too long: cancel={:?} close={:?}",
        elapsed,
        close_elapsed
    );
    format!(
        "CASE stalled_write_cancel PASS cancel_result={} transferred={} cancel_ms={} close_ms={}",
        final_code,
        transferred,
        elapsed.as_millis(),
        close_elapsed.as_millis()
    )
}

fn case_pending_read_cancel() -> String {
    let name = wide(r"\\.\pipe\nexcab-micro-pending-read");
    let server = create_instance(&name, true);
    let event = Event::new();
    let client = connect_client(&name);
    let code = connect_server(server.0, &event);
    assert_eq!(code, 0, "server connect failed {code}");

    // Send a half header and stop writing.
    let partial = [0u8, 0u8];
    let mut written = 0u32;
    let ok = unsafe {
        WriteFile(
            client.0,
            partial.as_ptr(),
            partial.len() as u32,
            &mut written,
            ptr::null_mut(),
        )
    };
    assert_ne!(ok, 0, "client partial write failed");

    let mut buffer = [0u8; 4];
    let mut overlapped = new_overlapped(&event);
    // First read completes with the two partial bytes.
    let first = start_operation(server.0, &mut overlapped, |ptr| unsafe {
        ReadFile(server.0, buffer.as_mut_ptr(), 4, ptr::null_mut(), ptr)
    });
    let (first_code, first_read) = match first {
        Some(code) => (code, 2u32),
        None => wait_completion(server.0, &mut overlapped, 2_000),
    };
    assert_eq!(first_code, 0);
    assert_eq!(first_read, 2);

    // Second read waits for the rest of the header and stays pending.
    let mut overlapped2 = new_overlapped(&event);
    let pending = start_operation(server.0, &mut overlapped2, |ptr| unsafe {
        ReadFile(
            server.0,
            buffer.as_mut_ptr().add(2),
            2,
            ptr::null_mut(),
            ptr,
        )
    });
    assert!(
        pending.is_none(),
        "incomplete header read must be pending: {pending:?}"
    );
    std::thread::sleep(Duration::from_millis(30));
    let started = Instant::now();
    let cancel_ok = unsafe { CancelIoEx(server.0, &*overlapped2 as *const OVERLAPPED) };
    let cancel_error = if cancel_ok == 0 { last_error() } else { 0 };
    assert!(
        cancel_ok != 0,
        "CancelIoEx on pending read failed: {cancel_error}"
    );
    let (final_code, transferred) = wait_completion(server.0, &mut overlapped2, 2_000);
    let elapsed = started.elapsed();
    assert!(
        final_code == ERROR_OPERATION_ABORTED || final_code == 0,
        "unexpected cancelled read result {final_code}"
    );
    drop(overlapped);
    drop(overlapped2);
    drop(server);
    drop(client);
    format!(
        "CASE pending_read_cancel PASS cancel_result={} transferred={} cancel_ms={}",
        final_code,
        transferred,
        elapsed.as_millis()
    )
}

fn case_rebind_same_name() -> String {
    let name = wide(r"\\.\pipe\nexcab-micro-rebind-same-name");
    let started = Instant::now();
    for round in 0..3 {
        let server = create_instance(&name, true);
        let event = Event::new();
        let client = connect_client(&name);
        let code = connect_server(server.0, &event);
        assert_eq!(code, 0, "round {round} connect failed {code}");
        let payload = b"rebind-round";
        let (write_code, written) = write_all_overlapped(server.0, &event, payload);
        assert_eq!(write_code, 0);
        assert_eq!(written, payload.len());
        // Close listener and client; the name must be immediately reusable.
        drop(server);
        drop(client);
        let server2 = create_instance(&name, true);
        drop(server2);
    }
    // A free name check: missing pipe reports ERROR_FILE_NOT_FOUND.
    let missing = unsafe {
        CreateFileW(
            name.as_ptr(),
            GENERIC_READ,
            0,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    assert_eq!(missing, INVALID_HANDLE_VALUE);
    let error = last_error();
    assert_eq!(error, ERROR_FILE_NOT_FOUND, "name still present after close");
    let _ = ERROR_NOT_FOUND;
    format!(
        "CASE rebind_same_name PASS rounds=3 elapsed_ms={}",
        started.elapsed().as_millis()
    )
}

fn main() {
    let cases: Vec<(&str, fn() -> String)> = vec![
        ("complete_readback", case_complete_readback),
        ("stalled_write_cancel", case_stalled_write_cancel),
        ("pending_read_cancel", case_pending_read_cancel),
        ("rebind_same_name", case_rebind_same_name),
    ];
    let mut failed = 0;
    for (name, case) in cases {
        match std::panic::catch_unwind(case) {
            Ok(line) => println!("{line}"),
            Err(_) => {
                println!("CASE {name} FAIL");
                failed += 1;
            }
        }
    }
    if failed > 0 {
        println!("RESULT FAIL failed={failed}");
        std::process::exit(1);
    }
    println!("RESULT PASS cases=4");
}
