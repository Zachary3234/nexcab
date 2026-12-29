use std::{
    ffi::OsString,
    os::windows::{
        ffi::{OsStrExt, OsStringExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    process::Child,
    ptr,
};

use windows_sys::Win32::{
    Foundation::{
        ERROR_INSUFFICIENT_BUFFER, ERROR_LOCK_VIOLATION, ERROR_NO_MORE_FILES,
        ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SHARING_VIOLATION, ERROR_SUCCESS, GENERIC_READ,
        GENERIC_WRITE, INVALID_HANDLE_VALUE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        TCP_TABLE_OWNER_PID_LISTENER,
    },
    Networking::WinSock::{AF_INET, AF_INET6},
    Storage::FileSystem::{
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_OPEN_REPARSE_POINT,
        FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TYPE_UNKNOWN, GetFileType, LOCKFILE_EXCLUSIVE_LOCK,
        LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, OPEN_ALWAYS, OPEN_EXISTING, SYNCHRONIZE,
    },
    System::{
        Console::{
            AllocConsole, CTRL_BREAK_EVENT, FreeConsole, GenerateConsoleCtrlEvent, GetConsoleMode,
            GetConsoleWindow, GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
            SetStdHandle,
        },
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
            TH32CS_SNAPPROCESS,
        },
        IO::OVERLAPPED,
        Pipes::GetNamedPipeServerProcessId,
        Services::{
            CloseServiceHandle, ControlService, OpenSCManagerW, OpenServiceW,
            QUERY_SERVICE_CONFIGW, QueryServiceConfigW, QueryServiceStatusEx, SC_HANDLE,
            SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_CONTROL_STOP, SERVICE_QUERY_CONFIG,
            SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_STATUS,
            SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOPPED, StartServiceW,
        },
        Threading::{
            CREATE_NEW_PROCESS_GROUP, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
            QueryFullProcessImageNameW, WaitForSingleObject,
        },
    },
};

use super::*;
use windows_path::{account_is_current, file_info, open_object, same_name, same_path, wide};

const SERVICE: &str = "NexCabDaemon";
const RUNTIME_ENV: &str = "USERNAME";

pub(super) fn open_lock(
    path: &Path,
    prefix: bool,
    create: bool,
) -> std::result::Result<File, LockFailure> {
    let path = canonical_windows(path)
        .map_err(|error| LockFailure::Open(io::Error::other(error.to_string())))?;
    let classify = |error: io::Error| {
        if matches!(
            error.raw_os_error().map(|code| code as u32),
            Some(ERROR_LOCK_VIOLATION | ERROR_SHARING_VIOLATION)
        ) {
            LockFailure::Busy
        } else {
            LockFailure::Open(error)
        }
    };
    let share = if prefix {
        0
    } else {
        FILE_SHARE_READ | FILE_SHARE_WRITE
    };
    let file = open_object(
        &path,
        GENERIC_READ | GENERIC_WRITE,
        share,
        if create { OPEN_ALWAYS } else { OPEN_EXISTING },
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_ATTRIBUTE_NORMAL,
    )
    .map_err(classify)?;
    let info = file_info(&file, &path).map_err(LockFailure::Open)?;
    if info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0 || info.nNumberOfLinks != 1 {
        return Err(LockFailure::Open(io::Error::other(
            "unsafe Windows lock file",
        )));
    }
    if !prefix {
        let mut lock = OVERLAPPED::default();
        // SAFETY: the file is open and the OVERLAPPED has offset zero.
        if unsafe {
            LockFileEx(
                file.as_raw_handle(),
                LOCKFILE_FAIL_IMMEDIATELY | LOCKFILE_EXCLUSIVE_LOCK,
                0,
                u32::MAX,
                u32::MAX,
                &mut lock,
            )
        } == 0
        {
            return Err(classify(io::Error::last_os_error()));
        }
    }
    Ok(file)
}

struct ServiceHandle(SC_HANDLE);

impl Drop for ServiceHandle {
    fn drop(&mut self) {
        // SAFETY: this object owns the SCM handle.
        unsafe { CloseServiceHandle(self.0) };
    }
}

impl ServiceHandle {
    fn open(access: u32) -> io::Result<Option<Self>> {
        let service_name = wide(OsStr::new(SERVICE));
        // SAFETY: null selects the local SCM database.
        let scm = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) };
        if scm.is_null() {
            return Err(io::Error::last_os_error());
        }
        let scm = Self(scm);
        // SAFETY: service_name is NUL-terminated and scm is live.
        let service = unsafe {
            OpenServiceW(
                scm.0,
                service_name.as_ptr(),
                SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS | access,
            )
        };
        if !service.is_null() {
            return Ok(Some(Self(service)));
        }
        let error = io::Error::last_os_error();
        if error.raw_os_error() == Some(ERROR_SERVICE_DOES_NOT_EXIST as i32) {
            Ok(None)
        } else {
            Err(error)
        }
    }

    fn snapshot(&self, ctx: &Context) -> io::Result<ServiceStatus> {
        let mut bytes = 0;
        // SAFETY: the null buffer and zero size request only the configuration size.
        unsafe { QueryServiceConfigW(self.0, ptr::null_mut(), 0, &mut bytes) };
        if !(size_of::<QUERY_SERVICE_CONFIGW>() as u32..=8192).contains(&bytes) {
            return Err(io::Error::other(
                "invalid Windows service configuration size",
            ));
        }
        let mut config = vec![0usize; (bytes as usize).div_ceil(size_of::<usize>())];
        let pointer = config.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        // SAFETY: pointer-aligned storage contains at least bytes writable bytes.
        if unsafe { QueryServiceConfigW(self.0, pointer, bytes, &mut bytes) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the system initialized the structure and strings in config.
        let (config, buffer) = unsafe {
            (
                &*pointer,
                std::slice::from_raw_parts(
                    config.as_ptr().cast::<u16>(),
                    config.len() * size_of::<usize>() / size_of::<u16>(),
                ),
            )
        };
        let string = |pointer: *const u16| {
            let offset = (pointer as usize).checked_sub(buffer.as_ptr() as usize)?;
            if !offset.is_multiple_of(size_of::<u16>()) {
                return None;
            }
            let suffix = buffer.get(offset / size_of::<u16>()..)?;
            let end = suffix.iter().position(|unit| *unit == 0)?;
            Some(&suffix[..end])
        };
        let command = string(config.lpBinaryPathName)
            .ok_or_else(|| io::Error::other("invalid Windows service image command"))?;
        let expected = [
            ctx.program_dir.join("NexCabService.exe"),
            executable(&ctx.program_dir, "nexcabd"),
            ctx.home.clone(),
        ];
        if !command_matches(command, &expected) {
            return Ok(ServiceStatus::Foreign);
        }
        let account = string(config.lpServiceStartName)
            .ok_or_else(|| io::Error::other("invalid Windows service account"))?;
        if !account_is_current(account)? {
            return Ok(ServiceStatus::Foreign);
        }
        let mut status = SERVICE_STATUS_PROCESS::default();
        // SAFETY: the returned status buffer is initialized and has the advertised size.
        if unsafe {
            QueryServiceStatusEx(
                self.0,
                SC_STATUS_PROCESS_INFO,
                ptr::addr_of_mut!(status).cast(),
                size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut bytes,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(ServiceStatus::Owned {
            state: status.dwCurrentState,
            start: config.dwStartType,
            pid: status.dwProcessId,
        })
    }
}

fn command_matches(mut command: &[u16], expected: &[PathBuf; 3]) -> bool {
    const QUOTE: u16 = b'"' as u16;
    const SPACE: u16 = b' ' as u16;
    for (index, path) in expected.iter().enumerate() {
        if index > 0 {
            if command.first() != Some(&SPACE) {
                return false;
            }
            let leading = command.iter().take_while(|unit| **unit == SPACE).count();
            command = &command[leading..];
        }
        let Some(argument) = command.strip_prefix(&[QUOTE]) else {
            return false;
        };
        let Some(end) = argument.iter().position(|unit| *unit == QUOTE) else {
            return false;
        };
        let expected: Vec<_> = path.as_os_str().encode_wide().collect();
        if end == 0 || !same_name(&argument[..end], &expected) {
            return false;
        }
        command = &argument[end + 1..];
    }
    command.is_empty()
}

enum ServiceStatus {
    Absent,
    Foreign,
    Owned { state: u32, start: u32, pid: u32 },
}

fn snapshot(ctx: &Context) -> Result<ServiceStatus> {
    ServiceHandle::open(0)?
        .map_or(Ok(ServiceStatus::Absent), |service| service.snapshot(ctx))
        .map_err(Error::from)
}

pub(super) fn inspect(ctx: &Context) -> Result<Value> {
    let (ownership, active, start) = match snapshot(ctx)? {
        ServiceStatus::Absent => ("absent", "inactive", "unknown".to_owned()),
        ServiceStatus::Foreign => ("foreign", "unknown", "unknown".to_owned()),
        ServiceStatus::Owned { state, start, .. } => {
            let active = match state {
                SERVICE_RUNNING => "active",
                SERVICE_STOPPED => "inactive",
                _ => "unknown",
            };
            ("owned", active, start.to_string())
        }
    };
    Ok(json!({
        "unit": ctx.unit_path,
        "ownership": ownership,
        "managed_by_systemd": false,
        "enabled": start,
        "active": active,
    }))
}

fn started_service_pid(ctx: &Context) -> Result<Option<u32>> {
    match snapshot(ctx)? {
        ServiceStatus::Owned {
            state: SERVICE_RUNNING,
            pid,
            ..
        } if pid > 0 => Ok(Some(pid)),
        ServiceStatus::Owned { .. } => Ok(None),
        _ => Err(blocked("Windows service ownership changed after starting")),
    }
}

pub(super) fn start_managed(ctx: &Context) -> Result<PathBuf> {
    let service = ServiceHandle::open(SERVICE_START)?
        .ok_or_else(|| blocked("Windows service ownership cannot be proven"))?;
    if !matches!(
        service.snapshot(ctx)?,
        ServiceStatus::Owned {
            state: SERVICE_STOPPED,
            ..
        }
    ) {
        return Err(blocked(
            "the owned Windows service must still be stopped before verification",
        ));
    }
    // SAFETY: service is an open, rechecked SCM handle. No arguments are passed.
    if unsafe { StartServiceW(service.0, 0, ptr::null()) } == 0 {
        return Err(blocked(format!(
            "Windows service start failed: {}",
            io::Error::last_os_error()
        )));
    }
    Ok(user_runtime())
}

pub(super) fn stop(ctx: &Context, budget: Duration) -> Result<()> {
    let unowned = || blocked("Windows service ownership cannot be proven");
    let ServiceStatus::Owned { state, .. } = snapshot(ctx)? else {
        return Err(unowned());
    };
    if state != SERVICE_STOPPED {
        let service = ServiceHandle::open(SERVICE_STOP)?.ok_or_else(unowned)?;
        let ServiceStatus::Owned { state, .. } = service.snapshot(ctx)? else {
            return Err(unowned());
        };
        if state != SERVICE_STOPPED {
            let mut status = SERVICE_STATUS::default();
            // SAFETY: the rechecked handle has stop rights and status is writable.
            if unsafe { ControlService(service.0, SERVICE_CONTROL_STOP, &mut status) } == 0 {
                return Err(blocked(format!(
                    "Windows service stop failed: {}",
                    io::Error::last_os_error()
                )));
            }
        }
    }
    let end = Instant::now() + budget;
    loop {
        match snapshot(ctx)? {
            ServiceStatus::Owned {
                state: SERVICE_STOPPED,
                ..
            } if matches!(probe_lock(&ctx.lock_path), Ok(false)) => return Ok(()),
            ServiceStatus::Owned { .. } if Instant::now() < end => {
                thread::sleep(Duration::from_millis(200))
            }
            _ => break,
        }
    }
    Err(blocked(
        "Windows service stop or instance lock release cannot be confirmed",
    ))
}

fn user_runtime() -> PathBuf {
    std::env::var_os(RUNTIME_ENV)
        .filter(|name| !name.is_empty())
        .map_or_else(|| PathBuf::from("default"), PathBuf::from)
}

pub(super) fn cli_environment(command: &mut Command, runtime: &Path) {
    command.env(RUNTIME_ENV, runtime);
}

pub(super) fn make_runtime(opid: &str, restore: bool) -> Result<PathBuf> {
    if opid.is_empty()
        || !opid
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
    {
        return Err(blocked("invalid Windows verification runtime identifier"));
    }
    let label = if restore { "restore" } else { "upgrade" };
    Ok(PathBuf::from(format!("nexcab-{label}-{opid}")))
}

pub(super) enum Process {
    Transient(Child),
    Pinned(OwnedHandle, u32),
}

impl Process {
    pub(super) fn pid(&self) -> u32 {
        match self {
            Self::Transient(child) => child.id(),
            Self::Pinned(_, pid) => *pid,
        }
    }

    pub(super) fn exited(&mut self) -> bool {
        // A failed wait cannot establish that the attributed process is live.
        (unsafe { WaitForSingleObject(self.handle(), 0) }) != WAIT_TIMEOUT
    }

    fn handle(&self) -> std::os::windows::io::RawHandle {
        match self {
            Self::Transient(child) => child.as_raw_handle(),
            Self::Pinned(handle, _) => handle.as_raw_handle(),
        }
    }

    pub(super) fn stop(&mut self, lock: &Path) -> verify::StopEvidence {
        let Self::Transient(child) = self else {
            return verify::StopEvidence {
                confirmed: false,
                exit_ok: false,
                detail: Some(
                    "the Windows verification process is not a transient child".to_owned(),
                ),
            };
        };
        // SAFETY: the child handle is kept live and its process group was created at spawn.
        let done = unsafe {
            WaitForSingleObject(child.as_raw_handle(), 0) == WAIT_OBJECT_0
                || (GenerateConsoleCtrlEvent(CTRL_BREAK_EVENT, child.id()) != 0
                    && WaitForSingleObject(child.as_raw_handle(), 15_000) == WAIT_OBJECT_0)
        };
        let confirmed = done && matches!(probe_lock(lock), Ok(false));
        let exit_ok = confirmed
            && child
                .try_wait()
                .is_ok_and(|status| status.is_some_and(|status| status.success()));
        verify::StopEvidence {
            confirmed,
            exit_ok,
            detail: (!confirmed)
                .then(|| "Windows verification daemon stop is not confirmed".to_owned()),
        }
    }
}

pub(super) fn ensure_console() -> Result<()> {
    // Match app::signals. A CREATE_NO_WINDOW process can belong to a
    // console process list without a window usable by the daemon.
    // SAFETY: the system returns a borrowed window handle, used only as a predicate.
    if !unsafe { GetConsoleWindow() }.is_null() {
        return Ok(());
    }

    let streams = [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE];
    let redirected = streams.map(|stream| {
        // SAFETY: the handles belong to this process and mode is writable.
        unsafe {
            let handle = GetStdHandle(stream);
            let mut mode = 0;
            if handle.is_null()
                || handle == INVALID_HANDLE_VALUE
                || GetConsoleMode(handle, &mut mode) != 0
            {
                return None;
            }
            let kind = GetFileType(handle);
            (kind != FILE_TYPE_UNKNOWN).then_some((handle, kind))
        }
    });
    // SAFETY: only the short-lived worker detaches. It has not launched
    // the transient daemon or its process group yet.
    if unsafe { FreeConsole() } == 0 {
        return Err(blocked(format!(
            "FreeConsole failed: {}",
            io::Error::last_os_error()
        )));
    }
    // SAFETY: the worker is now detached, including for a windowless caller.
    let failure = (unsafe { AllocConsole() } == 0).then(io::Error::last_os_error);
    for (stream, saved) in streams.into_iter().zip(redirected) {
        // SAFETY: preserve only still-valid redirections, never old console buffers.
        if let Some((handle, kind)) = saved
            && (unsafe { GetFileType(handle) } != kind
                || unsafe { SetStdHandle(stream, handle) } == 0)
        {
            return Err(blocked("cannot preserve redirected standard handles"));
        }
    }
    if let Some(error) = failure {
        return Err(blocked(format!("AllocConsole failed: {error}")));
    }
    // SAFETY: use the borrowed handle only to verify the daemon's startup condition.
    if unsafe { GetConsoleWindow() }.is_null() {
        return Err(blocked("no console window for the verification daemon"));
    }
    Ok(())
}

pub(super) fn launch(program: &Path, home: &Path, runtime: &Path) -> Result<Process> {
    ensure_console()?;
    let mut command = Command::new(executable(program, "nexcabd"));
    command
        .args([OsStr::new("--home"), home.as_os_str()])
        .creation_flags(CREATE_NEW_PROCESS_GROUP)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cli_environment(&mut command, runtime);
    command.spawn().map(Process::Transient).map_err(Error::from)
}

fn pin_process(pid: u32, image: &Path) -> Option<Process> {
    // SAFETY: requesting query and wait permissions creates a non-inherited process handle.
    let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid) };
    if handle.is_null() {
        return None;
    }
    // SAFETY: OpenProcess returns a newly owned handle for a successful call.
    let handle = unsafe { OwnedHandle::from_raw_handle(handle) };
    let mut name = vec![0u16; 32768];
    let mut size = name.len() as u32;
    // SAFETY: name contains size writable code units and handle is live.
    if unsafe {
        QueryFullProcessImageNameW(handle.as_raw_handle(), 0, name.as_mut_ptr(), &mut size)
    } == 0
    {
        return None;
    }
    let path = OsString::from_wide(name.get(..size as usize)?);
    if !same_path(&path, image.as_os_str()) {
        return None;
    }
    let mut process = Process::Pinned(handle, pid);
    (!process.exited()).then_some(process)
}

fn service_child(parent: u32, image: &Path) -> io::Result<Option<Process>> {
    // SAFETY: the snapshot contains process records and does not target remote machines.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: the successful snapshot handle is newly owned.
    let snapshot = unsafe { OwnedHandle::from_raw_handle(snapshot) };
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..PROCESSENTRY32W::default()
    };
    let mut child = None;
    // SAFETY: snapshot is live and entry has the required size.
    let mut more = unsafe { Process32FirstW(snapshot.as_raw_handle(), &mut entry) };
    while more != 0 {
        if entry.th32ParentProcessID == parent
            && let Some(process) = pin_process(entry.th32ProcessID, image)
        {
            if child.is_some() {
                return Ok(None);
            }
            child = Some(process);
        }
        // SAFETY: snapshot is live and entry is writable.
        more = unsafe { Process32NextW(snapshot.as_raw_handle(), &mut entry) };
    }
    let error = io::Error::last_os_error();
    if error.raw_os_error() != Some(ERROR_NO_MORE_FILES as i32) {
        return Err(error);
    }
    Ok(child)
}

fn owned_daemon(ctx: &Context) -> Result<Option<Process>> {
    let Some(service_pid) = started_service_pid(ctx)? else {
        return Ok(None);
    };
    Ok(service_child(
        service_pid,
        &executable(&ctx.program_dir, "nexcabd"),
    )?)
}

pub(super) fn pin_managed(ctx: &Context) -> Result<Process> {
    let end = Instant::now() + READY_TIMEOUT;
    loop {
        if let Some(process) = owned_daemon(ctx)? {
            return Ok(process);
        }
        if Instant::now() >= end {
            return Err(blocked("Windows service child did not become attributable"));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

pub(super) fn managed_pid(ctx: &Context) -> Option<u32> {
    owned_daemon(ctx)
        .ok()
        .flatten()
        .map(|process| process.pid())
}

pub(super) fn pipe_pid(runtime: &Path) -> Option<u32> {
    let endpoint = nexcab_platform::AdminEndpoint::from_pipe_name(format!(
        "nexcab-admin-{}",
        runtime.to_str()?
    ))
    .ok()?;
    let file = open_object(
        Path::new(endpoint.as_pipe_path()),
        GENERIC_READ | GENERIC_WRITE,
        0,
        OPEN_EXISTING,
        0,
    )
    .ok()?;
    let mut pid = 0;
    // SAFETY: pid is writable and file is a live local pipe endpoint.
    let result = unsafe { GetNamedPipeServerProcessId(file.as_raw_handle(), &mut pid) };
    (result != 0 && pid != 0).then_some(pid)
}

pub(super) fn holder_matches(ctx: &Context) -> bool {
    owned_daemon(ctx).ok().flatten().is_some_and(|mut process| {
        !process.exited() && pipe_pid(&user_runtime()) == Some(process.pid()) && !process.exited()
    })
}

pub(super) fn listener_matches(address: SocketAddr, pid: u32) -> bool {
    let family = if address.is_ipv4() { AF_INET } else { AF_INET6 };
    let mut bytes = 0;
    // SAFETY: a null table requests just the required size.
    let error = unsafe {
        GetExtendedTcpTable(
            ptr::null_mut(),
            &mut bytes,
            0,
            u32::from(family),
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    };
    if error != ERROR_INSUFFICIENT_BUFFER || !(4..=64 * 1024 * 1024).contains(&bytes) {
        return false;
    }
    let mut table = vec![0u32; (bytes as usize).div_ceil(size_of::<u32>())];
    // SAFETY: table is DWORD-aligned and has at least bytes writable bytes.
    if unsafe {
        GetExtendedTcpTable(
            table.as_mut_ptr().cast(),
            &mut bytes,
            0,
            u32::from(family),
            TCP_TABLE_OWNER_PID_LISTENER,
            0,
        )
    } != ERROR_SUCCESS
    {
        return false;
    }
    let count = table[0] as usize;
    let stride = if address.is_ipv4() {
        size_of::<MIB_TCPROW_OWNER_PID>()
    } else {
        size_of::<MIB_TCP6ROW_OWNER_PID>()
    };
    if count > (table.len() - 1) * size_of::<u32>() / stride {
        return false;
    }
    match address {
        SocketAddr::V4(address) => {
            // SAFETY: the successful query returned count initialized, DWORD-aligned IPv4 records.
            let rows = unsafe {
                std::slice::from_raw_parts(
                    table[1..].as_ptr().cast::<MIB_TCPROW_OWNER_PID>(),
                    count,
                )
            };
            rows.iter().any(|row| {
                row.dwOwningPid == pid
                    && u16::from_be(row.dwLocalPort as u16) == address.port()
                    && row.dwLocalAddr.to_ne_bytes() == address.ip().octets()
            })
        }
        SocketAddr::V6(address) => {
            // SAFETY: the successful query returned count initialized, DWORD-aligned IPv6 records.
            let rows = unsafe {
                std::slice::from_raw_parts(
                    table[1..].as_ptr().cast::<MIB_TCP6ROW_OWNER_PID>(),
                    count,
                )
            };
            rows.iter().any(|row| {
                row.dwOwningPid == pid
                    && u16::from_be(row.dwLocalPort as u16) == address.port()
                    && row.ucLocalAddr == address.ip().octets()
            })
        }
    }
}

pub(super) fn stop_for_manual(ctx: &Context, _ledger: &Value) -> String {
    // A historical Windows operation does not retain either its process
    // handle or its console group reference. Observe without signalling it.
    stop_note(ctx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windowless_worker_prepares_a_console_and_preserves_redirected_streams() {
        const CHILD: &str = "NEXCAB_TEST_WINDOWLESS_WORKER";
        if std::env::var_os(CHILD).is_some() {
            // SAFETY: the test process only checks the borrowed handle for null.
            assert!(unsafe { GetConsoleWindow() }.is_null());
            ensure_console().unwrap();
            // SAFETY: the startup predicate must now agree with the resident daemon.
            assert!(!unsafe { GetConsoleWindow() }.is_null());
            ensure_console().unwrap();
            println!("worker stdout retained");
            eprintln!("worker stderr retained");
            return;
        }
        let output = Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "maintenance::service::windows::tests::windowless_worker_prepares_a_console_and_preserves_redirected_streams", "--nocapture"])
            .env(CHILD, "1")
            .creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("worker stdout retained"));
        assert!(String::from_utf8_lossy(&output.stderr).contains("worker stderr retained"));
    }

    #[test]
    fn windows_service_requires_three_exact_quoted_paths() {
        let expected = [
            PathBuf::from(r"C:\Program Files\NexCab\NexCabService.exe"),
            PathBuf::from(r"C:\Program Files\NexCab\bin\nexcabd.exe"),
            PathBuf::from(r"C:\NexCab Home"),
        ];
        let command = r#""c:\Program Files\NexCab\NexCabService.exe"  "C:\Program Files\NexCab\bin\nexcabd.exe" "c:\nexcab home""#;
        let units = |command: &str| command.encode_utf16().collect::<Vec<_>>();
        assert!(command_matches(&units(command), &expected));
        assert!(!command_matches(
            &units(&format!("{command} --extra")),
            &expected
        ));
        assert!(!command_matches(
            &units(&command.replace("bin", "elsewhere")),
            &expected
        ));
    }
}
