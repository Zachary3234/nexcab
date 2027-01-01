//! Native Windows validation probe for graceful shutdown.
//!
//! Launches real `nexcabd.exe` or the cfg(test) child driver through
//! `CreateProcessW` with `CREATE_NEW_PROCESS_GROUP` on a shared console, sends
//! `GenerateConsoleCtrlEvent` (`CTRL_BREAK_EVENT` to the child PID and
//! `CTRL_C_EVENT` in an independent console), captures stdout/stderr, waits on
//! the process handle, and records monotonic timings and exit codes.

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use nexcab_client::{AdminClient, AdminError};
use nexcab_platform::{AdminEndpoint, IpcError, IpcStream};
use nexcab_protocol::admin::{
    encode_request, AdminRequest, AdminRequestBody, ADMIN_PROTOCOL_VERSION,
};
use nexcab_protocol::frame::{read_frame, write_frame};
use windows_sys::Win32::Foundation::{
    CloseHandle, SetHandleInformation, GENERIC_READ, GENERIC_WRITE, HANDLE, HANDLE_FLAG_INHERIT,
    WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL,
    FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX,
};
use windows_sys::Win32::System::Console::{
    AllocConsole, GenerateConsoleCtrlEvent, GetConsoleWindow, SetConsoleCtrlHandler,
};
use windows_sys::Win32::System::Pipes::{
    CreateNamedPipeW, PeekNamedPipe, WaitNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, GetExitCodeProcess, TerminateProcess, WaitForSingleObject, CREATE_NEW_CONSOLE,
    CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS, PROCESS_INFORMATION, STARTF_USESTDHANDLES,
    STARTUPINFOW,
};

const CTRL_C_EVENT: u32 = 0;
const CTRL_BREAK_EVENT: u32 = 1;
const PIPE_BUFFER_BYTES: u32 = 4_096;
// Schema version of the first-release database (`SCHEMA_VERSION` in
// `crates/daemon/src/storage/migration.rs`); the baseline reset creates the
// complete v1 schema in one step with no per-version migration path.
const EXPECTED_SQLITE_USER_VERSION: i64 = 1;

type ProbeResult<T> = Result<T, String>;

fn wide(text: &str) -> Vec<u16> {
    let mut value: Vec<u16> = text.encode_utf16().collect();
    value.push(0);
    value
}

fn last_os_error() -> u32 {
    std::io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32
}

unsafe extern "system" fn ignore_console_event(_ctrl_type: u32) -> i32 {
    1
}

fn ensure_console() -> ProbeResult<()> {
    unsafe {
        if GetConsoleWindow().is_null() && AllocConsole() == 0 {
            return Err(format!("AllocConsole failed: OS error {}", last_os_error()));
        }
        if SetConsoleCtrlHandler(Some(ignore_console_event), 1) == 0 {
            return Err(format!(
                "SetConsoleCtrlHandler failed: OS error {}",
                last_os_error()
            ));
        }
    }
    Ok(())
}

struct OwnedHandle(HANDLE);

unsafe impl Send for OwnedHandle {}

impl OwnedHandle {
    fn new(handle: HANDLE) -> ProbeResult<Self> {
        if handle.is_null() || handle == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
            return Err(format!("invalid handle: OS error {}", last_os_error()));
        }
        Ok(Self(handle))
    }
    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedHandle {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn inheritable_file(path: &Path, access: u32, disposition: u32) -> ProbeResult<OwnedHandle> {
    let mut path_w = wide(&path.to_string_lossy());
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 1,
    };
    let handle = unsafe {
        CreateFileW(
            path_w.as_mut_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &attributes,
            disposition,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    };
    OwnedHandle::new(handle)
}

struct Child {
    process: OwnedHandle,
    pid: u32,
    stderr: PathBuf,
    exit: Option<i32>,
    terminated_by_probe: bool,
}

impl Child {
    fn wait(&mut self, timeout: Duration) -> Option<i32> {
        if let Some(code) = self.exit {
            return Some(code);
        }
        let millis = timeout.as_millis().min(u32::MAX as u128) as u32;
        let waited = unsafe { WaitForSingleObject(self.process.raw(), millis) };
        if waited == WAIT_OBJECT_0 {
            let mut code = 0u32;
            unsafe {
                GetExitCodeProcess(self.process.raw(), &mut code);
            }
            self.exit = Some(code as i32);
            Some(code as i32)
        } else {
            None
        }
    }

    fn exited(&mut self) -> Option<i32> {
        self.wait(Duration::from_millis(0))
    }

    fn terminate(&mut self) {
        if self.exit.is_none() {
            unsafe {
                TerminateProcess(self.process.raw(), 1);
                WaitForSingleObject(self.process.raw(), 5_000);
            }
            self.terminated_by_probe = true;
            self.exit = Some(1);
        }
    }

    fn stderr_text(&self) -> String {
        std::fs::read_to_string(&self.stderr).unwrap_or_default()
    }
}

impl Drop for Child {
    fn drop(&mut self) {
        if self.exit.is_none() {
            self.terminate();
        }
    }
}

fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.chars().any(|c| c.is_whitespace() || c == '"') {
        return arg.to_owned();
    }
    let mut quoted = String::from("\"");
    let mut backslashes = 0usize;
    for character in arg.chars() {
        if character == '\\' {
            backslashes += 1;
        } else {
            if character == '"' {
                quoted.push_str(&"\\".repeat(backslashes * 2 + 1));
                quoted.push('"');
                backslashes = 0;
            } else {
                quoted.push_str(&"\\".repeat(backslashes));
                backslashes = 0;
                quoted.push(character);
            }
        }
    }
    quoted.push_str(&"\\".repeat(backslashes * 2));
    quoted.push('"');
    quoted
}

fn spawn_child(
    exe: &Path,
    args: &[String],
    envs: &[(&str, String)],
    stdout: &Path,
    stderr: &Path,
    creation_flags: u32,
) -> ProbeResult<Child> {
    if let Some(parent) = stdout.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir stdout parent: {e}"))?;
    }
    if let Some(parent) = stderr.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir stderr parent: {e}"))?;
    }
    let h_out = inheritable_file(stdout, GENERIC_WRITE, CREATE_ALWAYS)?;
    let h_err = inheritable_file(stderr, GENERIC_WRITE, CREATE_ALWAYS)?;
    let nul_path = wide("NUL");
    let h_in = OwnedHandle::new(unsafe {
        CreateFileW(
            nul_path.as_ptr(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: ptr::null_mut(),
                bInheritHandle: 1,
            },
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            ptr::null_mut(),
        )
    })?;
    unsafe {
        SetHandleInformation(h_out.raw(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        SetHandleInformation(h_err.raw(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
        SetHandleInformation(h_in.raw(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT);
    }

    let mut command_line = format!("{}", quote_arg(&exe.to_string_lossy()));
    for arg in args {
        command_line.push(' ');
        command_line.push_str(&quote_arg(arg));
    }
    let mut command_w = wide(&command_line);
    let exe_w = wide(&exe.to_string_lossy());

    for (key, value) in envs {
        std::env::set_var(key, value);
    }
    let mut startup: STARTUPINFOW = unsafe { std::mem::zeroed() };
    startup.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
    startup.dwFlags = STARTF_USESTDHANDLES;
    startup.hStdInput = h_in.raw();
    startup.hStdOutput = h_out.raw();
    startup.hStdError = h_err.raw();
    let mut info: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
    let created = unsafe {
        CreateProcessW(
            exe_w.as_ptr(),
            command_w.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            creation_flags,
            ptr::null(),
            ptr::null(),
            &startup,
            &mut info,
        )
    };
    let create_error = if created == 0 {
        Some(last_os_error())
    } else {
        None
    };
    for (key, _) in envs {
        std::env::remove_var(key);
    }
    drop(h_out);
    drop(h_err);
    drop(h_in);
    if let Some(code) = create_error {
        return Err(format!(
            "CreateProcessW failed for {}: OS error {code}",
            exe.display()
        ));
    }
    unsafe {
        CloseHandle(info.hThread);
    }
    Ok(Child {
        process: OwnedHandle(info.hProcess),
        pid: info.dwProcessId,
        stderr: stderr.to_path_buf(),
        exit: None,
        terminated_by_probe: false,
    })
}

fn send_console_event(event: u32, group_id: u32) -> ProbeResult<u32> {
    let ok = unsafe { GenerateConsoleCtrlEvent(event, group_id) };
    if ok == 0 {
        Err(format!(
            "GenerateConsoleCtrlEvent({event},{group_id}) failed: OS error {}",
            last_os_error()
        ))
    } else {
        Ok(ok as u32)
    }
}

fn read_text(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

fn private_dir(path: &Path) -> ProbeResult<()> {
    std::fs::create_dir_all(path).map_err(|e| format!("create {}: {e}", path.display()))?;
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "Administrator".to_owned());
    let grant = format!("{user}:(OI)(CI)F");
    let output = std::process::Command::new("icacls")
        .arg(path)
        .args(["/inheritance:r", "/grant:r", &grant])
        .output()
        .map_err(|e| format!("run icacls: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "icacls failed for {}: {}",
            path.display(),
            String::from_utf8_lossy(&output.stdout)
        ));
    }
    Ok(())
}

fn write_file(path: &Path, content: &str) -> ProbeResult<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("mkdir: {e}"))?;
    }
    std::fs::write(path, content).map_err(|e| format!("write {}: {e}", path.display()))
}

fn reserve_port() -> ProbeResult<(TcpListener, u16)> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind port: {e}"))?;
    let port = listener
        .local_addr()
        .map_err(|e| format!("addr: {e}"))?
        .port();
    Ok((listener, port))
}

fn free_port() -> ProbeResult<u16> {
    reserve_port().map(|(_, port)| port)
}

fn parse_duration_ms(token: &str) -> Option<f64> {
    let value = token
        .trim()
        .strip_prefix("Some(")
        .and_then(|rest| rest.strip_suffix(')'))
        .unwrap_or(token.trim());
    if let Some(number) = value.strip_suffix("ms") {
        number.trim().parse::<f64>().ok()
    } else if let Some(number) = value.strip_suffix("µs") {
        number.trim().parse::<f64>().ok().map(|v| v / 1000.0)
    } else if let Some(number) = value.strip_suffix("ns") {
        number.trim().parse::<f64>().ok().map(|v| v / 1_000_000.0)
    } else if let Some(number) = value.strip_suffix('s') {
        number.trim().parse::<f64>().ok().map(|v| v * 1000.0)
    } else {
        None
    }
}

fn parse_timing_ms(text: &str, key: &str) -> Option<Option<f64>> {
    let line = text
        .lines()
        .find(|line| line.contains("nexcabd: shutdown timing:"))?;
    let prefix = format!("{key}=");
    for token in line.split_whitespace() {
        if let Some(value) = token.strip_prefix(&prefix) {
            if value == "None" {
                return Some(None);
            }
            return Some(parse_duration_ms(value));
        }
    }
    None
}

fn check_timing_values(stderr: &str, label: &str, strict_tasks: bool) -> ProbeResult<String> {
    let parse_field = |key: &str| -> ProbeResult<f64> {
        let value = parse_timing_ms(stderr, key)
            .ok_or_else(|| format!("{label}: missing timing field {key}"))?;
        value.ok_or_else(|| format!("{label}: timing field {key} is None"))
    };
    let gateway = parse_field("gateway_observed_at_t0")?;
    if !gateway.is_finite() || gateway < 0.0 {
        return Err(format!("{label}: invalid gateway timing {gateway}"));
    }
    let tasks = parse_field("tasks_collected_at_t0")?;
    let join = parse_field("join_returned_at_t0")?;
    let admin = parse_field("admin_released_at_t0")?;
    let storage = parse_field("storage_started_at_t0")?;
    let released = parse_field("released_at_t0")?;
    let drain_deadline = (gateway + 100.0).min(120.0);
    let tasks_ok = if strict_tasks { tasks <= 120.0 } else { true };
    if !(tasks_ok
        && join <= 160.0
        && admin <= storage
        && storage <= 200.0
        && storage <= released
        && released - storage <= 2_000.0)
    {
        return Err(format!(
            "{label}: budget overrun G={gateway:.2} drain_deadline={drain_deadline:.2} tasks={tasks:.2} join={join:.2} admin={admin:.2} storage={storage:.2} released={released:.2}"
        ));
    }
    Ok(format!(
        "gateway_observed_at_t0={gateway:.2}ms drain_deadline={drain_deadline:.2}ms tasks_collected_at_t0={tasks:.2}ms join_returned_at_t0={join:.2}ms admin_released_at_t0={admin:.2}ms storage_started_at_t0={storage:.2}ms released_at_t0={released:.2}ms"
    ))
}

struct Probe {
    work: PathBuf,
    bin_dir: PathBuf,
    child_exe: PathBuf,
    artifacts: PathBuf,
    lines: Vec<String>,
    failed: usize,
    passed: usize,
    cleanup_notes: Vec<String>,
}

impl Probe {
    fn emit(&mut self, line: String) {
        println!("{line}");
        self.lines.push(line);
    }

    fn record<T: std::fmt::Display>(&mut self, name: &str, result: ProbeResult<T>) {
        match result {
            Ok(detail) => {
                self.passed += 1;
                self.emit(format!("CASE {name} PASS {detail}"));
            }
            Err(detail) => {
                self.failed += 1;
                self.emit(format!("CASE {name} FAIL {detail}"));
            }
        }
    }

    fn home(&self, case: &str) -> PathBuf {
        self.work.join("homes").join(case)
    }

    fn artifact(&self, case: &str, suffix: &str) -> PathBuf {
        self.artifacts.join(format!("{case}.{suffix}"))
    }

    fn setup_home(
        &self,
        case: &str,
        port: Option<u16>,
        services: &[(&str, &str)],
    ) -> ProbeResult<PathBuf> {
        let home = self.home(case);
        if path_entry_exists(&home) {
            return Err(format!(
                "refusing to reuse existing home {}",
                home.display()
            ));
        }
        private_dir(&home)?;
        private_dir(&home.join("services"))?;
        if let Some(port) = port {
            let (_reservation, mut node_port) = reserve_port()?;
            if node_port == port {
                node_port = free_port()?;
            }
            write_file(
                &home.join("config.toml"),
                &format!(
                    "[daemon]\nport = {node_port}\nlisten = [\"127.0.0.1\"]\nmode = \"passive\"\ngateway = \"127.0.0.1:{port}\"\n"
                ),
            )?;
        }
        for (id, content) in services {
            write_file(&home.join("services").join(format!("{id}.toml")), content)?;
        }
        Ok(home)
    }

    fn cleanup_home(&mut self, home: &Path, case: &str) {
        let daemon_log = home.join("logs").join("nexcabd.log");
        if daemon_log.exists() {
            let target = self.artifact(case, "daemon.log");
            let _ = std::fs::copy(&daemon_log, &target);
        }
        if home.exists() {
            match std::fs::remove_dir_all(home) {
                Ok(()) => self
                    .cleanup_notes
                    .push(format!("removed {}", home.display())),
                Err(error) => self
                    .cleanup_notes
                    .push(format!("RETAINED {}: {error}", home.display())),
            }
        }
    }

    fn spawn_daemon(&self, case: &str, home: &Path, detached: bool) -> ProbeResult<Child> {
        let stdout = self.artifact(case, "stdout.log");
        let stderr = self.artifact(case, "stderr.log");
        let args = vec!["--home".to_owned(), home.to_string_lossy().into_owned()];
        let flags = if detached {
            DETACHED_PROCESS
        } else {
            CREATE_NEW_PROCESS_GROUP
        };
        spawn_child(
            &self.bin_dir.join("nexcabd.exe"),
            &args,
            &[],
            &stdout,
            &stderr,
            flags,
        )
    }

    fn spawn_driver(
        &self,
        case: &str,
        home: &Path,
        barrier_stage: Option<&str>,
        barrier_dir: Option<&Path>,
        trigger: Option<&Path>,
        fault: Option<&str>,
        pending_evidence: Option<&Path>,
        detached: bool,
    ) -> ProbeResult<Child> {
        let stdout = self.artifact(case, "stdout.log");
        let stderr = self.artifact(case, "stderr.log");
        let args = vec![
            "--exact".to_owned(),
            "app::windows_tests::child_driver".to_owned(),
            "--nocapture".to_owned(),
        ];
        let mut envs: Vec<(&str, String)> = vec![(
            "CAB008_WINSTOP_CHILD_HOME",
            home.to_string_lossy().into_owned(),
        )];
        if let Some(stage) = barrier_stage {
            envs.push(("CAB008_WINSTOP_BARRIER_STAGE", stage.to_owned()));
        }
        if let Some(dir) = barrier_dir {
            envs.push((
                "CAB008_WINSTOP_BARRIER_DIR",
                dir.to_string_lossy().into_owned(),
            ));
        }
        if let Some(trigger) = trigger {
            envs.push((
                "CAB008_WINSTOP_TRIGGER",
                trigger.to_string_lossy().into_owned(),
            ));
        }
        if let Some(fault) = fault {
            envs.push(("CAB008_WINSTOP_FAULT", fault.to_owned()));
        }
        if let Some(path) = pending_evidence {
            envs.push((
                "CAB008_WINSTOP_PENDING_EVIDENCE",
                path.to_string_lossy().into_owned(),
            ));
        }
        let flags = if detached {
            DETACHED_PROCESS
        } else {
            CREATE_NEW_PROCESS_GROUP
        };
        spawn_child(&self.child_exe, &args, &envs, &stdout, &stderr, flags)
    }

    fn wait_ready(&self, home: &Path, child: &mut Child, timeout: Duration) -> ProbeResult<String> {
        let log_path = home.join("logs").join("nexcabd.log");
        let deadline = Instant::now() + timeout;
        loop {
            let log = read_text(&log_path);
            let has_gateway = log.contains("gateway listening: http://");
            let has_admin = log.contains("admin endpoint listening: ");
            if has_gateway && has_admin && admin_ping().is_ok() {
                return Ok(log);
            }
            if let Some(code) = child.exited() {
                return Err(format!(
                    "child exited before ready code={code} stderr={}",
                    child.stderr_text().lines().collect::<Vec<_>>().join(" | ")
                ));
            }
            if Instant::now() >= deadline {
                return Err(format!("ready timeout log={log}"));
            }
            thread::sleep(Duration::from_millis(20));
        }
    }

    fn check_timing_strict(
        &self,
        stderr: &str,
        label: &str,
        strict_tasks: bool,
    ) -> ProbeResult<String> {
        check_timing_values(stderr, label, strict_tasks)
    }

    fn check_timing(&self, stderr: &str, label: &str) -> ProbeResult<String> {
        self.check_timing_strict(stderr, label, true)
    }

    fn restart_verify_same_home(
        &self,
        case: &str,
        home: &Path,
        port: Option<u16>,
        expected_node_id: Option<&str>,
    ) -> ProbeResult<String> {
        self.restart_with_check(case, home, port, expected_node_id, || Ok(()))
    }

    fn restart_with_check<F>(
        &self,
        case: &str,
        home: &Path,
        port: Option<u16>,
        expected_node_id: Option<&str>,
        check: F,
    ) -> ProbeResult<String>
    where
        F: FnOnce() -> ProbeResult<()>,
    {
        let label = format!("{case}_restart");
        let mut child = self.spawn_daemon(&label, home, false)?;
        self.wait_ready(home, &mut child, Duration::from_secs(10))?;
        let status = admin_status()?;
        if let Some(expected) = expected_node_id {
            if status.node_id != expected {
                return Err(format!(
                    "{case}: restart node identity changed from {expected} to {}",
                    status.node_id
                ));
            }
        }
        if let Some(port) = port {
            let addr = gateway_addr_from_log(home, child.pid)
                .ok_or_else(|| format!("{case}: restart gateway address missing from log"))?;
            if addr.port() != port {
                return Err(format!(
                    "{case}: restart gateway port {} != expected {port}",
                    addr.port()
                ));
            }
        }
        check()?;
        let started = Instant::now();
        send_console_event(CTRL_BREAK_EVENT, child.pid)?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| format!("{case}: restart daemon did not exit"))?;
        let wall = started.elapsed();
        let stderr = child.stderr_text();
        if code != 0 {
            return Err(format!(
                "{case}: restart exit={code} stderr={}",
                stderr.trim().replace('\n', " | ")
            ));
        }
        let timing = self.check_timing(&stderr, &label)?;
        drop(child);
        self.verify_released(case, port)?;
        Ok(format!(
            "restart_same_home=true restart_node_id={} restart_port={:?} restart_wall_ms={:.2} {timing}",
            status.node_id,
            port,
            wall.as_secs_f64() * 1000.0
        ))
    }

    fn verify_released(&self, case: &str, port: Option<u16>) -> ProbeResult<()> {
        match admin_ping() {
            Err(AdminError::Ipc(IpcError::NotRunning)) => {}
            other => {
                return Err(format!(
                    "{case}: admin endpoint still reachable after exit: {other:?}"
                ));
            }
        }
        if let Some(port) = port {
            let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            if TcpStream::connect_timeout(&addr, Duration::from_millis(300)).is_ok() {
                return Err(format!("{case}: gateway port {port} still reachable"));
            }
            let rebound = TcpListener::bind(addr)
                .map_err(|e| format!("{case}: gateway port {port} not rebindable: {e}"))?;
            drop(rebound);
        }
        Ok(())
    }
}

fn admin_ping() -> Result<(), AdminError> {
    let endpoint = AdminEndpoint::default_for_user().map_err(|e| AdminError::Ipc(e))?;
    let mut client = AdminClient::connect(&endpoint)?;
    client.ping()
}

fn admin_status() -> ProbeResult<nexcab_protocol::admin::DaemonStatus> {
    let endpoint = AdminEndpoint::default_for_user().map_err(|e| e.to_string())?;
    let mut client = AdminClient::connect(&endpoint).map_err(|e| e.to_string())?;
    client.status().map_err(|e| e.to_string())
}

fn raw_connect() -> ProbeResult<IpcStream> {
    let endpoint = AdminEndpoint::default_for_user().map_err(|e| e.to_string())?;
    IpcStream::connect(&endpoint).map_err(|e| e.to_string())
}

fn encoded_frame(body: AdminRequestBody) -> ProbeResult<Vec<u8>> {
    let payload = encode_request(&AdminRequest {
        protocol: ADMIN_PROTOCOL_VERSION,
        body,
    })
    .map_err(|e| format!("encode request: {e}"))?;
    let mut bytes = Vec::new();
    write_frame(&mut bytes, &payload).map_err(|e| format!("frame request: {e}"))?;
    Ok(bytes)
}

struct RawPipe {
    handle: OwnedHandle,
}

impl RawPipe {
    #[cfg(not(windows))]
    fn connect() -> ProbeResult<Self> {
        Err("native pipe probes require Windows".into())
    }

    #[cfg(windows)]
    fn connect() -> ProbeResult<Self> {
        let endpoint = AdminEndpoint::default_for_user().map_err(|e| e.to_string())?;
        let path = wide(endpoint.as_pipe_path());
        for attempt in 0..50 {
            let handle = unsafe {
                CreateFileW(
                    path.as_ptr(),
                    GENERIC_READ | GENERIC_WRITE,
                    0,
                    ptr::null(),
                    OPEN_EXISTING,
                    0,
                    ptr::null_mut(),
                )
            };
            if handle != windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
                return Ok(Self {
                    handle: OwnedHandle::new(handle)?,
                });
            }
            let error = last_os_error();
            if error == 231 && attempt < 49 {
                let waited = unsafe { WaitNamedPipeW(path.as_ptr(), 100) };
                if waited == 0 {
                    return Err(format!(
                        "WaitNamedPipeW failed: OS error {}",
                        last_os_error()
                    ));
                }
                continue;
            }
            return Err(format!("raw pipe connect failed: OS error {error}"));
        }
        Err("raw pipe connect retries exhausted".to_owned())
    }

    fn write_all_bytes(&mut self, data: &[u8]) -> ProbeResult<()> {
        let mut offset = 0usize;
        while offset < data.len() {
            let mut written = 0u32;
            let slice = &data[offset..];
            let ok = unsafe {
                WriteFile(
                    self.handle.raw(),
                    slice.as_ptr(),
                    slice.len() as u32,
                    &mut written,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(format!(
                    "raw pipe write failed: OS error {}",
                    last_os_error()
                ));
            }
            if written == 0 {
                return Err("raw pipe write made no progress".to_owned());
            }
            offset += written as usize;
        }
        Ok(())
    }

    fn bytes_available(&self) -> ProbeResult<u32> {
        let mut available = 0u32;
        let ok = unsafe {
            PeekNamedPipe(
                self.handle.raw(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &mut available,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return Err(format!(
                "PeekNamedPipe failed: OS error {}",
                last_os_error()
            ));
        }
        Ok(available)
    }
}

impl Read for RawPipe {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let mut read = 0u32;
        let ok = unsafe {
            ReadFile(
                self.handle.raw(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                &mut read,
                ptr::null_mut(),
            )
        };
        if ok != 0 {
            return Ok(read as usize);
        }
        let error = std::io::Error::last_os_error();
        let code = error.raw_os_error().map(|value| value as u32);
        if matches!(code, Some(109) | Some(232) | Some(233)) {
            Ok(0)
        } else {
            Err(error)
        }
    }
}

impl Write for RawPipe {
    fn write(&mut self, buffer: &[u8]) -> std::io::Result<usize> {
        self.write_all_bytes(buffer)
            .map_err(std::io::Error::other)?;
        Ok(buffer.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

struct SecondaryProbe {
    join: std::thread::JoinHandle<ProbeResult<bool>>,
    receiver: std::sync::mpsc::Receiver<bool>,
}

/// Connects a second admin client, sends a valid ping, and proves the server
/// does not answer it within `wait` while the first request/connection is
/// pending. The caller joins after stopping the daemon.
fn secondary_connection_pending(wait: Duration) -> ProbeResult<SecondaryProbe> {
    let mut pipe = RawPipe::connect()?;
    let ping = encoded_frame(AdminRequestBody::Ping)?;
    pipe.write_all_bytes(&ping)?;
    let (sender, receiver) = std::sync::mpsc::channel();
    let join = std::thread::spawn(move || -> ProbeResult<bool> {
        let result = read_frame(&mut pipe);
        let responded = matches!(result, Ok(Some(_)));
        let _ = sender.send(responded);
        Ok(responded)
    });
    match receiver.recv_timeout(wait) {
        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(SecondaryProbe { join, receiver }),
        Ok(responded) => {
            let _ = join.join();
            Err(format!(
                "second admin connection answered while first should be pending: responded={responded}"
            ))
        }
        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
            let _ = join.join();
            Err("second admin connection reader ended before response check".to_owned())
        }
    }
}

impl SecondaryProbe {
    fn finish_after_stop(self, label: &str) -> ProbeResult<bool> {
        drop(self.receiver);
        let responded = self
            .join
            .join()
            .map_err(|_| format!("{label}: secondary probe thread panicked"))??;
        if responded {
            return Err(format!(
                "{label}: second admin connection received a response during stop"
            ));
        }
        Ok(false)
    }
}

fn wait_server_busy(
    label: &str,
    per_wait: Duration,
    total: Duration,
) -> ProbeResult<SecondaryProbe> {
    let deadline = Instant::now() + total;
    loop {
        match secondary_connection_pending(per_wait) {
            Ok(probe) => return Ok(probe),
            Err(error) => {
                if Instant::now() >= deadline {
                    return Err(format!("{label}: server did not become busy: {error}"));
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
}

fn node_id_from_log(home: &Path) -> Option<String> {
    let log = read_text(&home.join("logs").join("nexcabd.log"));
    let mut found = None;
    for line in log.lines() {
        let Some(index) = line.find("node_id=") else {
            continue;
        };
        let rest = &line[index + "node_id=".len()..];
        let Some(token) = rest.split_whitespace().next() else {
            continue;
        };
        if token.len() == 64 && token.chars().all(|c| c.is_ascii_hexdigit()) {
            found = Some(token.to_owned());
        }
    }
    found
}

fn wait_raw_bytes(
    pipe: &RawPipe,
    minimum: u32,
    timeout: Duration,
    label: &str,
) -> ProbeResult<u32> {
    let deadline = Instant::now() + timeout;
    loop {
        let available = pipe.bytes_available()?;
        if available >= minimum {
            return Ok(available);
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "{label}: raw pipe bytes_available={available} < {minimum} after {timeout:?}"
            ));
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn evidence_lines(path: &Path) -> Vec<String> {
    read_text(path).lines().map(str::to_owned).collect()
}

fn field_value<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}=");
    line.split_whitespace()
        .find_map(|token| token.strip_prefix(&prefix))
}

fn wait_pending_event(
    path: &Path,
    kind: &str,
    start_line: usize,
    timeout: Duration,
) -> ProbeResult<(u64, u32, usize)> {
    let deadline = Instant::now() + timeout;
    loop {
        let lines = evidence_lines(path);
        for (index, line) in lines.iter().enumerate().skip(start_line) {
            if !line.starts_with("pending ") {
                continue;
            }
            if field_value(line, "kind") != Some(kind) {
                continue;
            }
            let id = field_value(line, "id")
                .and_then(|value| value.parse::<u64>().ok())
                .ok_or_else(|| format!("pending line missing id: {line}"))?;
            let requested = field_value(line, "requested")
                .and_then(|value| value.parse::<u32>().ok())
                .ok_or_else(|| format!("pending line missing requested: {line}"))?;
            return Ok((id, requested, index));
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timeout waiting pending kind={kind} start_line={start_line} lines={lines:?}"
            ));
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn event_index(lines: &[String], prefix: &str, id: u64, kind: &str) -> Option<usize> {
    let id_prefix = format!("{prefix} id={id} ");
    let kind_token = format!("kind={kind}");
    lines.iter().position(|line| {
        line.starts_with(&id_prefix) && line.split_whitespace().any(|token| token == kind_token)
    })
}

fn wait_event_resolution(
    path: &Path,
    id: u64,
    kind: &str,
    pending_index: usize,
    timeout: Duration,
) -> ProbeResult<(u32, usize, usize)> {
    let deadline = Instant::now() + timeout;
    loop {
        let lines = evidence_lines(path);
        let confirmed = event_index(&lines, "confirmed", id, kind);
        let released = event_index(&lines, "released", id, kind);
        if let (Some(confirmed_index), Some(released_index)) = (confirmed, released) {
            if pending_index < confirmed_index && confirmed_index < released_index {
                let final_code = field_value(&lines[confirmed_index], "final_code")
                    .and_then(|value| value.parse::<u32>().ok())
                    .ok_or_else(|| {
                        format!(
                            "confirmed line missing final_code: {}",
                            lines[confirmed_index]
                        )
                    })?;
                return Ok((final_code, confirmed_index, released_index));
            }
            return Err(format!(
                "pending/confirmed/released order invalid for id={id}: pending={pending_index} confirmed={confirmed_index} released={released_index} lines={lines:?}"
            ));
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timeout waiting confirmed/released id={id} kind={kind} lines={lines:?}"
            ));
        }
        thread::sleep(Duration::from_millis(5));
    }
}

fn assert_no_resolution_yet(path: &Path, id: u64, kind: &str) -> ProbeResult<()> {
    let lines = evidence_lines(path);
    if event_index(&lines, "confirmed", id, kind).is_some()
        || event_index(&lines, "released", id, kind).is_some()
    {
        return Err(format!(
            "operation id={id} resolved before stop trigger: lines={lines:?}"
        ));
    }
    Ok(())
}

fn build_raw_pipe_first_instance(pipe_name: &str) -> ProbeResult<OwnedHandle> {
    let path = format!(r"\\.\pipe\{pipe_name}");
    let name_w = wide(&path);
    let attributes = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 0,
    };
    let handle = unsafe {
        CreateNamedPipeW(
            name_w.as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
            PIPE_UNLIMITED_INSTANCES,
            PIPE_BUFFER_BYTES,
            PIPE_BUFFER_BYTES,
            0,
            &attributes,
        )
    };
    OwnedHandle::new(handle)
}

fn blocked_admin_client() -> ProbeResult<IpcStream> {
    let mut client = raw_connect()?;
    client
        .write_all(&[0u8, 0u8])
        .map_err(|e| format!("write partial header: {e}"))?;
    client
        .flush()
        .map_err(|e| format!("flush partial header: {e}"))?;
    Ok(client)
}

fn service_toml(name: &str, entries: &[(&str, &str, &str)]) -> String {
    let mut text = format!("name = \"{name}\"\nenabled = true\n");
    for (id, endpoint, upstream) in entries {
        text.push_str(&format!(
            "\n[[entries]]\nid = \"{id}\"\nendpoint_type = \"http_path\"\nendpoint = \"{endpoint}\"\nupstream = \"{upstream}\"\n"
        ));
    }
    text
}

fn large_service_list_home(probe: &Probe, case: &str, port: u16) -> ProbeResult<PathBuf> {
    let home = probe.setup_home(case, Some(port), &[])?;
    for index in 0..24 {
        let name = format!("Service-{index:03}-{}", "x".repeat(180));
        let first_id = format!("first-{index:03}");
        let second_id = format!("second-{index:03}");
        let first_path = format!("/g{index:03}/first/");
        let second_path = format!("/g{index:03}/second/");
        let toml = service_toml(
            &name,
            &[
                (&first_id, &first_path, "http://127.0.0.1:9/"),
                (&second_id, &second_path, "http://127.0.0.1:9/"),
            ],
        );
        write_file(
            &home.join("services").join(format!("grp-{index:03}.toml")),
            &toml,
        )?;
    }
    Ok(home)
}

struct Upstream {
    addr: SocketAddr,
    accepted: Arc<Mutex<usize>>,
}

fn start_upstream(delay: Duration, stream_forever: bool) -> ProbeResult<Upstream> {
    let listener = TcpListener::bind("127.0.0.1:0").map_err(|e| format!("bind upstream: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("upstream addr: {e}"))?;
    let accepted = Arc::new(Mutex::new(0usize));
    let counter = Arc::clone(&accepted);
    thread::spawn(move || {
        for incoming in listener.incoming() {
            let Ok(mut stream) = incoming else { break };
            *counter.lock().unwrap() += 1;
            let mut buffer = [0u8; 4096];
            let _ = stream.read(&mut buffer);
            thread::sleep(delay);
            if stream_forever {
                let mut keep = [0u8; 1];
                loop {
                    match stream.read(&mut keep) {
                        Ok(0) | Err(_) => break,
                        Ok(_) => {}
                    }
                }
            } else {
                let body = b"short";
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\nshort",
                    body.len()
                );
                let _ = stream.write_all(response.as_bytes());
                let _ = stream.flush();
            }
        }
    });
    Ok(Upstream { addr, accepted })
}

fn http_get(addr: SocketAddr, path: &str, timeout: Duration) -> ProbeResult<String> {
    let mut stream =
        TcpStream::connect_timeout(&addr, timeout).map_err(|e| format!("connect gateway: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .map_err(|e| format!("read timeout: {e}"))?;
    let request = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n");
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("write request: {e}"))?;
    stream.flush().map_err(|e| format!("flush request: {e}"))?;
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    Ok(String::from_utf8_lossy(&response).into_owned())
}

fn gateway_addr_from_log(home: &Path, pid: u32) -> Option<SocketAddr> {
    let log = read_text(&home.join("logs").join("nexcabd.log"));
    let marker = "gateway listening: http://";
    let pid_token = format!("pid={pid}");
    for line in log.lines() {
        if !line.contains(marker) || !line.contains(&pid_token) {
            continue;
        }
        let rest = &line[line.find(marker)? + "gateway listening: ".len()..];
        let token = rest.split_whitespace().next()?;
        if let Some(addr) = token.strip_prefix("http://") {
            if let Ok(parsed) = addr.parse::<SocketAddr>() {
                return Some(parsed);
            }
        }
    }
    None
}

fn handler_calls_from_stderr(stderr: &str) -> Option<u32> {
    for line in stderr.lines() {
        if let Some(index) = line.find("handler_calls=") {
            let rest = &line[index + "handler_calls=".len()..];
            let token = rest.split_whitespace().next()?;
            if let Ok(value) = token.parse::<u32>() {
                return Some(value);
            }
        }
    }
    None
}

fn request_to_observe_ms_from_stderr(stderr: &str) -> Option<u64> {
    for line in stderr.lines() {
        if let Some(index) = line.find("request_to_observe_ms=") {
            let rest = &line[index + "request_to_observe_ms=".len()..];
            let token = rest.split_whitespace().next()?;
            if let Ok(value) = token.parse::<u64>() {
                return Some(value);
            }
        }
    }
    None
}

fn case_idle_break(probe: &mut Probe) -> ProbeResult<String> {
    let case = "idle_break";
    let port = free_port()?;
    let home = probe.setup_home(case, Some(port), &[])?;
    let mut child = probe.spawn_daemon(case, &home, false)?;
    let result = (|| -> ProbeResult<String> {
        probe.wait_ready(&home, &mut child, Duration::from_secs(10))?;
        let status_before = admin_status()?;
        let started = Instant::now();
        send_console_event(CTRL_BREAK_EVENT, child.pid)?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "daemon did not exit within 5s".to_owned())?;
        let wall = started.elapsed();
        let stderr = child.stderr_text();
        if code != 0 {
            return Err(format!(
                "exit={code} wall={wall:?} stderr={}",
                stderr.lines().collect::<Vec<_>>().join(" | ")
            ));
        }
        let log = read_text(&home.join("logs").join("nexcabd.log"));
        if !log.contains("gateway listening: http://")
            || !log.contains("admin endpoint listening: ")
        {
            return Err(format!("missing listening logs: {log}"));
        }
        if log.contains("gateway shutdown budget:") {
            return Err(format!("unexpected budget diagnostic on success: {log}"));
        }
        if !log.contains("shutdown: admin endpoint released")
            || !log.contains("shutdown: closing storage and log")
        {
            return Err(format!("missing shutdown log markers: {log}"));
        }
        let timing = probe.check_timing(&stderr, case)?;
        let calls = handler_calls_from_stderr(&stderr)
            .ok_or_else(|| format!("missing handler_calls in stderr: {stderr}"))?;
        if calls < 1 {
            return Err(format!("handler_calls={calls}"));
        }
        probe.verify_released(case, Some(port))?;
        let restart = probe.restart_verify_same_home(
            case,
            &home,
            Some(port),
            Some(&status_before.node_id),
        )?;
        Ok(format!(
            "exit=0 send_to_exit_wall_ms={:.2} handler_calls={calls} node_id={} {timing} {restart}",
            wall.as_secs_f64() * 1000.0,
            status_before.node_id
        ))
    })();
    drop(child);
    probe.cleanup_home(&home, case);
    result
}

fn case_no_console(probe: &mut Probe) -> ProbeResult<String> {
    let case = "startup_no_console";
    let port = free_port()?;
    let home = probe.setup_home(case, Some(port), &[])?;
    let mut child = probe.spawn_daemon(case, &home, true)?;
    let result = (|| -> ProbeResult<String> {
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "no-console daemon did not exit".to_owned())?;
        let stderr = child.stderr_text();
        if code == 0 {
            return Err(format!("expected nonzero, got 0; stderr={stderr}"));
        }
        if !stderr.contains("no console attached") {
            return Err(format!("missing no-console diagnostic: {stderr}"));
        }
        probe.verify_released(case, Some(port))?;
        let restart = probe.restart_verify_same_home(case, &home, Some(port), None)?;
        Ok(format!(
            "exit={code} diagnostic_present=true pre_stop_identity=absent {restart} detail={}",
            stderr.trim().replace('\n', " | ")
        ))
    })();
    drop(child);
    probe.cleanup_home(&home, case);
    result
}

fn case_bind_conflict(probe: &mut Probe) -> ProbeResult<String> {
    let case = "startup_bind_conflict";
    let port = free_port()?;
    let home = probe.setup_home(case, Some(port), &[])?;
    let user = std::env::var("USERNAME").unwrap_or_else(|_| "Administrator".to_owned());
    let pipe_name = format!("nexcab-admin-{user}");
    let mut holder = Some(build_raw_pipe_first_instance(&pipe_name)?);
    let result = (|| -> ProbeResult<String> {
        let mut child = probe.spawn_daemon(case, &home, false)?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "daemon did not exit on bind conflict".to_owned())?;
        let stderr = child.stderr_text();
        if code == 0 {
            return Err(format!("expected nonzero, got 0; stderr={stderr}"));
        }
        if !(stderr.contains("already in use") || stderr.contains("admin endpoint")) {
            return Err(format!("missing bind-conflict diagnostic: {stderr}"));
        }
        let log = read_text(&home.join("logs").join("nexcabd.log"));
        if log.contains("gateway listening: http://") {
            return Err(format!("gateway started despite bind conflict: {log}"));
        }
        let expected = node_id_from_log(&home)
            .ok_or_else(|| format!("missing pre-stop identity in log: {log}"))?;
        drop(holder.take());
        let restart = probe.restart_verify_same_home(case, &home, Some(port), Some(&expected))?;
        Ok(format!(
            "conflict_exit={code} {restart} detail={}",
            stderr.trim().replace('\n', " | ")
        ))
    })();
    drop(holder);
    probe.cleanup_home(&home, case);
    result
}

fn case_refresh_failure(probe: &mut Probe, suffix: &str, fault: &str) -> ProbeResult<String> {
    let case = format!("startup_refresh_failure_{suffix}");
    let port = free_port()?;
    let home = probe.setup_home(&case, Some(port), &[])?;
    let result = (|| -> ProbeResult<String> {
        let mut child =
            probe.spawn_driver(&case, &home, None, None, None, Some(fault), None, false)?;
        let code = child
            .wait(Duration::from_secs(10))
            .ok_or_else(|| "refresh-failure driver did not exit".to_owned())?;
        let stderr = child.stderr_text();
        if code == 0 {
            return Err(format!("expected nonzero, got 0; stderr={stderr}"));
        }
        let expected_log = if suffix == "first" {
            "failed to flush gateway startup log"
        } else {
            "failed to flush admin startup log"
        };
        if !stderr.contains(expected_log) || !stderr.contains("startup failure") {
            return Err(format!(
                "missing refresh failure diagnostic ({expected_log}): {stderr}"
            ));
        }
        let log = read_text(&home.join("logs").join("nexcabd.log"));
        if suffix == "second" && !log.contains("gateway listening: http://") {
            return Err(format!("second refresh failure missing first log: {log}"));
        }
        let expected = node_id_from_log(&home)
            .ok_or_else(|| format!("missing pre-stop identity in log: {log}"))?;
        probe.verify_released(&case, Some(port))?;
        let restart = probe.restart_verify_same_home(&case, &home, Some(port), Some(&expected))?;
        Ok(format!(
            "fault={fault} exit={code} {restart} detail={}",
            stderr.trim().replace('\n', " | ")
        ))
    })();
    probe.cleanup_home(&home, &case);
    result
}

fn case_barrier(
    probe: &mut Probe,
    case: &str,
    stage: &str,
    port: u16,
    with_config: bool,
    hold_ms: u64,
    expect_gateway_log: bool,
) -> ProbeResult<String> {
    let home = probe.setup_home(case, if with_config { Some(port) } else { None }, &[])?;
    let barrier_dir = probe.work.join("barriers").join(case);
    if path_entry_exists(&barrier_dir) {
        return Err(format!(
            "refusing to reuse existing barrier dir {}",
            barrier_dir.display()
        ));
    }
    std::fs::create_dir_all(&barrier_dir).map_err(|e| format!("barrier dir: {e}"))?;
    let result = (|| -> ProbeResult<String> {
        let mut child = probe.spawn_driver(
            case,
            &home,
            Some(stage),
            Some(&barrier_dir),
            None,
            None,
            None,
            false,
        )?;
        let ready_path = barrier_dir.join(format!("{stage}.ready"));
        let release_path = barrier_dir.join(format!("{stage}.release"));
        let deadline = Instant::now() + Duration::from_secs(10);
        while !ready_path.exists() {
            if let Some(code) = child.exited() {
                return Err(format!(
                    "driver exited before barrier code={code} stderr={}",
                    child.stderr_text()
                ));
            }
            if Instant::now() >= deadline {
                return Err(format!("barrier {stage} ready timeout"));
            }
            thread::sleep(Duration::from_millis(5));
        }
        send_console_event(CTRL_BREAK_EVENT, child.pid)?;
        thread::sleep(Duration::from_millis(hold_ms));
        write_file(&release_path, "go")?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "driver did not exit after barrier release".to_owned())?;
        let stderr = child.stderr_text();
        if code == 0 {
            return Err(format!("expected nonzero, got 0; stderr={stderr}"));
        }
        let expected_stage = if stage == "ready_handshake" {
            "ready_wait"
        } else {
            stage
        };
        let marker = format!("startup cancelled at stage={expected_stage}");
        if !stderr.contains(&marker) {
            return Err(format!(
                "missing stage diagnostic ({marker}): stderr={stderr}"
            ));
        }
        let log = read_text(&home.join("logs").join("nexcabd.log"));
        if expect_gateway_log && !log.contains("gateway listening: http://") {
            return Err(format!("expected gateway listening log: {log}"));
        }
        if stage == "between_flushes" && log.contains("admin endpoint listening:") {
            return Err(format!("second listening log emitted before stop: {log}"));
        }
        if stage == "registered" && !log.is_empty() {
            return Err(format!("registered stage created log: {log}"));
        }
        probe.verify_released(case, if with_config { Some(port) } else { None })?;
        let expected_node_id = node_id_from_log(&home);
        let mut detail = format!(
            "stage={stage} exit={code} handler_calls={:?} pre_stop_identity={}",
            handler_calls_from_stderr(&stderr),
            expected_node_id.as_deref().unwrap_or("absent")
        );
        if let Some(latency) = request_to_observe_ms_from_stderr(&stderr) {
            detail.push_str(&format!(" request_to_observe_ms={latency}"));
        }
        if stage == "initialize" && hold_ms > 0 {
            let latency = request_to_observe_ms_from_stderr(&stderr)
                .ok_or_else(|| format!("missing observe latency: {stderr}"))?;
            if latency < hold_ms.saturating_sub(10) {
                return Err(format!(
                    "latch latency {latency}ms shorter than hold {hold_ms}ms"
                ));
            }
        }
        let restart = probe.restart_verify_same_home(
            case,
            &home,
            if with_config { Some(port) } else { None },
            expected_node_id.as_deref(),
        )?;
        detail.push(' ');
        detail.push_str(&restart);
        Ok(detail)
    })();
    probe.cleanup_home(&home, case);
    result
}

fn case_admin_incomplete(probe: &mut Probe, body: bool) -> ProbeResult<String> {
    let case = if body {
        "admin_incomplete_body"
    } else {
        "admin_incomplete_header"
    };
    let port = free_port()?;
    let home = probe.setup_home(case, Some(port), &[])?;
    let mut child = probe.spawn_daemon(case, &home, false)?;
    let result = (|| -> ProbeResult<String> {
        probe.wait_ready(&home, &mut child, Duration::from_secs(10))?;
        let status_before = admin_status()?;
        let mut client = RawPipe::connect()?;
        if body {
            let frame = encoded_frame(AdminRequestBody::Status)?;
            let partial_len = 4 + 2;
            client.write_all_bytes(&frame[..partial_len])?;
        } else {
            client.write_all_bytes(&[0u8, 0u8])?;
        }
        let secondary = wait_server_busy(case, Duration::from_millis(150), Duration::from_secs(3))?;
        let started = Instant::now();
        send_console_event(CTRL_BREAK_EVENT, child.pid)?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "daemon did not exit".to_owned())?;
        let wall = started.elapsed();
        let stderr = child.stderr_text();
        if code != 0 {
            return Err(format!("exit={code} stderr={stderr}"));
        }
        let timing = probe.check_timing(&stderr, case)?;
        secondary.finish_after_stop(case)?;
        drop(client);
        probe.verify_released(case, Some(port))?;
        let restart = probe.restart_verify_same_home(
            case,
            &home,
            Some(port),
            Some(&status_before.node_id),
        )?;
        Ok(format!(
            "exit=0 send_to_exit_wall_ms={:.2} pending_read_observed_second_blocked_150ms=true {timing} {restart}",
            wall.as_secs_f64() * 1000.0
        ))
    })();
    drop(child);
    probe.cleanup_home(&home, case);
    result
}

fn case_admin_normal_controls(probe: &mut Probe) -> ProbeResult<String> {
    let case = "admin_normal_controls";
    let port = free_port()?;
    let home = large_service_list_home(probe, case, port)?;
    let mut child = probe.spawn_daemon(case, &home, false)?;
    let result = (|| -> ProbeResult<String> {
        probe.wait_ready(&home, &mut child, Duration::from_secs(10))?;
        let status_before = admin_status()?;
        let endpoint = AdminEndpoint::default_for_user().map_err(|e| e.to_string())?;
        let mut client = AdminClient::connect(&endpoint).map_err(|e| format!("connect: {e}"))?;
        let listed = client.service_list().map_err(|e| format!("list: {e}"))?;
        if listed.groups.len() != 24 {
            return Err(format!("expected 24 groups, got {}", listed.groups.len()));
        }
        drop(client);
        // Measure the raw complete response payload size.
        let mut raw = RawPipe::connect()?;
        raw.write_all_bytes(&encoded_frame(AdminRequestBody::ServiceList)?)?;
        let payload = read_frame(&mut raw)
            .map_err(|e| format!("raw list frame: {e}"))?
            .ok_or_else(|| "raw list response missing".to_owned())?;
        let response_payload_bytes = payload.len();
        if response_payload_bytes <= 4096 {
            return Err(format!(
                "large service_list payload {response_payload_bytes} <= 4096"
            ));
        }
        drop(raw);
        for index in 0..3 {
            let mut fresh =
                AdminClient::connect(&endpoint).map_err(|e| format!("reconnect {index}: {e}"))?;
            fresh.ping().map_err(|e| format!("ping {index}: {e}"))?;
            fresh.status().map_err(|e| format!("status {index}: {e}"))?;
        }
        let mut broken = raw_connect()?;
        let _ = broken.write_all(&[0u8, 0u8]);
        drop(broken);
        thread::sleep(Duration::from_millis(30));
        let mut after = AdminClient::connect(&endpoint).map_err(|e| format!("after break: {e}"))?;
        after.ping().map_err(|e| format!("ping after break: {e}"))?;
        let status = after
            .status()
            .map_err(|e| format!("status after break: {e}"))?;
        drop(after);
        let started = Instant::now();
        send_console_event(CTRL_BREAK_EVENT, child.pid)?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "daemon did not exit".to_owned())?;
        let wall = started.elapsed();
        let stderr = child.stderr_text();
        if code != 0 {
            return Err(format!("exit={code} stderr={stderr}"));
        }
        let timing = probe.check_timing(&stderr, case)?;
        probe.verify_released(case, Some(port))?;
        let restart = probe.restart_verify_same_home(
            case,
            &home,
            Some(port),
            Some(&status_before.node_id),
        )?;
        Ok(format!(
            "groups=24 entries=48 response_payload_bytes={response_payload_bytes} reconnects=3 abrupt_disconnect_recovered=true node_id={} exit=0 wall_ms={:.2} {timing} {restart}",
            status.node_id,
            wall.as_secs_f64() * 1000.0
        ))
    })();
    drop(child);
    probe.cleanup_home(&home, case);
    result
}

fn case_admin_active_request_stop(probe: &mut Probe) -> ProbeResult<String> {
    let case = "admin_active_request_stop";
    let port = free_port()?;
    let home = large_service_list_home(probe, case, port)?;
    let mut child = probe.spawn_daemon(case, &home, false)?;
    let result = (|| -> ProbeResult<String> {
        probe.wait_ready(&home, &mut child, Duration::from_secs(10))?;
        let status_before = admin_status()?;
        // Measure one complete response length first.
        let mut normal = RawPipe::connect()?;
        normal.write_all_bytes(&encoded_frame(AdminRequestBody::ServiceList)?)?;
        let payload = read_frame(&mut normal)
            .map_err(|e| format!("normal list frame: {e}"))?
            .ok_or_else(|| "normal list response missing".to_owned())?;
        let response_frame_bytes = payload.len() + 4;
        drop(normal);
        // Pipeline enough valid requests that their total response bytes exceed
        // the pipe buffer while the client reads nothing.
        let request_count = 12usize;
        let mut pipelined = Vec::new();
        let frame = encoded_frame(AdminRequestBody::ServiceList)?;
        for _ in 0..request_count {
            pipelined.extend_from_slice(&frame);
        }
        let mut client = RawPipe::connect()?;
        client.write_all_bytes(&pipelined)?;
        let expected_total = request_count * response_frame_bytes;
        let deadline = Instant::now() + Duration::from_secs(3);
        let mut last = 0u32;
        let mut last_changed = Instant::now();
        loop {
            let available = client.bytes_available()?;
            if available != last {
                last = available;
                last_changed = Instant::now();
            }
            if available > 0 && last_changed.elapsed() >= Duration::from_millis(50) {
                break;
            }
            if Instant::now() >= deadline {
                return Err(format!(
                    "write pending state not observed: bytes_available={available} expected_total={expected_total}"
                ));
            }
            thread::sleep(Duration::from_millis(5));
        }
        let available = last;
        if (available as usize) >= expected_total {
            return Err(format!(
                "all pipelined responses fit in pipe: observed {available} >= expected {expected_total}"
            ));
        }
        let secondary = secondary_connection_pending(Duration::from_millis(150))?;
        let started = Instant::now();
        send_console_event(CTRL_BREAK_EVENT, child.pid)?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "daemon did not exit during active write".to_owned())?;
        let wall = started.elapsed();
        let stderr = child.stderr_text();
        if code != 0 {
            return Err(format!("active write exit={code} stderr={stderr}"));
        }
        let timing = probe.check_timing(&stderr, case)?;
        secondary.finish_after_stop(case)?;
        drop(client);
        probe.verify_released(case, Some(port))?;
        let restart = probe.restart_verify_same_home(
            case,
            &home,
            Some(port),
            Some(&status_before.node_id),
        )?;
        Ok(format!(
            "active_write_exit=0 pipelined_requests={request_count} response_frame_bytes={response_frame_bytes} expected_total_bytes={expected_total} observed_partial_bytes={available} second_connection_blocked_150ms=true wall_ms={:.2} {timing} {restart}",
            wall.as_secs_f64() * 1000.0
        ))
    })();
    drop(child);
    probe.cleanup_home(&home, case);
    result
}

fn case_admin_unread_response_stop(probe: &mut Probe) -> ProbeResult<String> {
    let case = "admin_unread_response_stop";
    let port = free_port()?;
    let home = probe.setup_home(case, Some(port), &[])?;
    let mut child = probe.spawn_daemon(case, &home, false)?;
    let result = (|| -> ProbeResult<String> {
        probe.wait_ready(&home, &mut child, Duration::from_secs(10))?;
        let status_before = admin_status()?;
        let mut client = RawPipe::connect()?;
        let ping_frame = encoded_frame(AdminRequestBody::Ping)?;
        client.write_all_bytes(&ping_frame)?;
        let available = wait_raw_bytes(
            &client,
            1,
            Duration::from_secs(2),
            "unread_response_written",
        )?;
        // The response is in the client pipe buffer and the server is blocked
        // on the next frame read of this connection, not back in accept.
        let secondary = secondary_connection_pending(Duration::from_millis(120))?;
        let started = Instant::now();
        send_console_event(CTRL_BREAK_EVENT, child.pid)?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "daemon did not exit with unread response".to_owned())?;
        let wall = started.elapsed();
        let stderr = child.stderr_text();
        if code != 0 {
            return Err(format!("unread response exit={code} stderr={stderr}"));
        }
        let timing = probe.check_timing(&stderr, case)?;
        secondary.finish_after_stop(case)?;
        let payload = read_frame(&mut client)
            .map_err(|e| format!("read response after stop: {e}"))?
            .ok_or_else(|| "response lost after unread stop".to_owned())?;
        let response = nexcab_protocol::admin::decode_response(&payload)
            .map_err(|e| format!("decode response after stop: {e}"))?;
        if !matches!(
            response.body,
            nexcab_protocol::admin::AdminResponseBody::Pong
        ) {
            return Err(format!(
                "unexpected response after stop: {:?}",
                response.body
            ));
        }
        drop(client);
        probe.verify_released(case, Some(port))?;
        let restart = probe.restart_verify_same_home(
            case,
            &home,
            Some(port),
            Some(&status_before.node_id),
        )?;
        Ok(format!(
            "unread_response_exit=0 response_bytes_available_before_stop={available} second_connection_blocked_120ms=true unread_response_preserved=true wall_ms={:.2} {timing} {restart}",
            wall.as_secs_f64() * 1000.0
        ))
    })();
    drop(child);
    probe.cleanup_home(&home, case);
    result
}

fn case_admin_legal_write_unconfirmed_new(probe: &mut Probe) -> ProbeResult<String> {
    let case = "admin_legal_write_unconfirmed_new";
    let port = free_port()?;
    let pre_service = service_toml("Preloaded", &[("pre", "/pre/", "http://127.0.0.1:9/")]);
    let web_toml = service_toml("Web", &[("api", "/api/", "http://127.0.0.1:9/")]);
    let home = probe.setup_home(case, Some(port), &[("pre", &pre_service)])?;
    let mut child = probe.spawn_daemon(case, &home, false)?;
    let result = (|| -> ProbeResult<String> {
        probe.wait_ready(&home, &mut child, Duration::from_secs(10))?;
        let status_before = admin_status()?;
        let mut client = RawPipe::connect()?;
        let request = encoded_frame(AdminRequestBody::ServiceAdd {
            group_id: "web".to_owned(),
            toml: web_toml.clone(),
        })?;
        client.write_all_bytes(&request)?;
        // The client deliberately never reads the response. Observe the commit
        // point on disk, then stop with the response unread.
        let file_path = home.join("services").join("web.toml");
        let deadline = Instant::now() + Duration::from_secs(3);
        loop {
            if read_text(&file_path) == web_toml {
                break;
            }
            if Instant::now() >= deadline {
                return Err("legal service add commit not observed on disk".to_owned());
            }
            thread::sleep(Duration::from_millis(5));
        }
        let secondary = secondary_connection_pending(Duration::from_millis(120))?;
        let started = Instant::now();
        send_console_event(CTRL_BREAK_EVENT, child.pid)?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "daemon did not exit after unconfirmed write".to_owned())?;
        let wall = started.elapsed();
        let stderr = child.stderr_text();
        if code != 0 {
            return Err(format!("unconfirmed write exit={code} stderr={stderr}"));
        }
        let timing = probe.check_timing(&stderr, case)?;
        secondary.finish_after_stop(case)?;
        drop(client);
        probe.verify_released(case, Some(port))?;
        let restart = probe.restart_with_check(
            case,
            &home,
            Some(port),
            Some(&status_before.node_id),
            || {
                if read_text(&file_path) != web_toml {
                    return Err("persisted web.toml mismatch after restart".to_owned());
                }
                let endpoint = AdminEndpoint::default_for_user().map_err(|e| e.to_string())?;
                let mut admin =
                    AdminClient::connect(&endpoint).map_err(|e| format!("restart connect: {e}"))?;
                let listed = admin
                    .service_list()
                    .map_err(|e| format!("restart list: {e}"))?;
                if listed.groups.len() != 2
                    || !listed.groups.iter().any(|group| group.group_id == "web")
                    || !listed.groups.iter().any(|group| group.group_id == "pre")
                {
                    return Err(format!(
                        "restart view inconsistent after unconfirmed write: {:?}",
                        listed.groups
                    ));
                }
                let directory = http_get(
                    format!("127.0.0.1:{port}").parse().unwrap(),
                    "/api/directory",
                    Duration::from_secs(3),
                )?;
                if !directory.starts_with("HTTP/1.1 200 OK")
                    || !directory.contains("\"group_id\":\"web\"")
                {
                    return Err(format!(
                        "restart directory view missing complete web group: {directory}"
                    ));
                }
                Ok(())
            },
        )?;
        Ok(format!(
            "legal_commit_observed_on_disk=true response_unread=true restart_view=complete_new exit=0 wall_ms={:.2} {timing} {restart}",
            wall.as_secs_f64() * 1000.0
        ))
    })();
    drop(child);
    probe.cleanup_home(&home, case);
    result
}

fn case_admin_legal_write_unconfirmed_old(probe: &mut Probe) -> ProbeResult<String> {
    let case = "admin_legal_write_unconfirmed_old";
    let port = free_port()?;
    let pre_service = service_toml("Preloaded", &[("pre", "/pre/", "http://127.0.0.1:9/")]);
    let web_toml = service_toml("Web", &[("api", "/api/", "http://127.0.0.1:9/")]);
    let home = probe.setup_home(case, Some(port), &[("pre", &pre_service)])?;
    let mut child = probe.spawn_daemon(case, &home, false)?;
    let result = (|| -> ProbeResult<String> {
        probe.wait_ready(&home, &mut child, Duration::from_secs(10))?;
        let status_before = admin_status()?;
        // First connection occupies the single management loop with a stalled
        // half frame, so the legal request on the second connection cannot be
        // processed before stop.
        let mut first = RawPipe::connect()?;
        first.write_all_bytes(&[0u8, 0u8])?;
        let mut legal = RawPipe::connect()?;
        let request = encoded_frame(AdminRequestBody::ServiceAdd {
            group_id: "web".to_owned(),
            toml: web_toml.clone(),
        })?;
        legal.write_all_bytes(&request)?;
        let started = Instant::now();
        send_console_event(CTRL_BREAK_EVENT, child.pid)?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "daemon did not exit with queued legal request".to_owned())?;
        let wall = started.elapsed();
        let stderr = child.stderr_text();
        if code != 0 {
            return Err(format!("queued legal request exit={code} stderr={stderr}"));
        }
        let timing = probe.check_timing(&stderr, case)?;
        drop(legal);
        drop(first);
        probe.verify_released(case, Some(port))?;
        let file_path = home.join("services").join("web.toml");
        let restart = probe.restart_with_check(
            case,
            &home,
            Some(port),
            Some(&status_before.node_id),
            || {
                if file_path.exists() {
                    return Err("queued legal request unexpectedly persisted web.toml".to_owned());
                }
                let endpoint = AdminEndpoint::default_for_user().map_err(|e| e.to_string())?;
                let mut admin =
                    AdminClient::connect(&endpoint).map_err(|e| format!("restart connect: {e}"))?;
                let listed = admin
                    .service_list()
                    .map_err(|e| format!("restart list: {e}"))?;
                if listed.groups.len() != 1
                    || !listed.groups.iter().any(|group| group.group_id == "pre")
                    || listed.groups.iter().any(|group| group.group_id == "web")
                {
                    return Err(format!(
                        "restart view not consistent old state: {:?}",
                        listed.groups
                    ));
                }
                Ok(())
            },
        )?;
        Ok(format!(
            "legal_request_sent_but_not_processed=true response_unread=true restart_view=consistent_old exit=0 wall_ms={:.2} {timing} {restart}",
            wall.as_secs_f64() * 1000.0
        ))
    })();
    drop(child);
    probe.cleanup_home(&home, case);
    result
}

fn wait_accepted(accepted: &Arc<Mutex<usize>>, timeout: Duration) -> ProbeResult<()> {
    let deadline = Instant::now() + timeout;
    while *accepted.lock().unwrap() == 0 {
        if Instant::now() >= deadline {
            return Err("upstream did not accept in time".to_owned());
        }
        thread::sleep(Duration::from_millis(5));
    }
    Ok(())
}

fn case_gateway_active_stream(probe: &mut Probe) -> ProbeResult<String> {
    let case = "gateway_active_stream";
    let upstream = start_upstream(Duration::from_millis(40), false)?;
    let port = free_port()?;
    let service = service_toml(
        "Svc",
        &[("api", "/svc/", &format!("http://{}/", upstream.addr))],
    );
    let home = probe.setup_home(case, Some(port), &[("svc", &service)])?;
    let mut child = probe.spawn_daemon(case, &home, false)?;
    let result = (|| -> ProbeResult<String> {
        probe.wait_ready(&home, &mut child, Duration::from_secs(10))?;
        let status_before = admin_status()?;
        let gateway: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let accepted = Arc::clone(&upstream.accepted);
        let get_thread =
            thread::spawn(move || http_get(gateway, "/api/svc/x", Duration::from_secs(3)));
        wait_accepted(&accepted, Duration::from_secs(3))?;
        let admin_status_now = admin_status()?;
        let started = Instant::now();
        send_console_event(CTRL_BREAK_EVENT, child.pid)?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "daemon did not exit with active gateway stream".to_owned())?;
        let wall = started.elapsed();
        let response = get_thread
            .join()
            .map_err(|_| "gateway client thread panicked".to_owned())?
            .map_err(|e| format!("gateway client failed: {e}"))?;
        let stderr = child.stderr_text();
        if code != 0 {
            return Err(format!("exit={code} stderr={stderr}"));
        }
        if !response.starts_with("HTTP/1.1 200 OK") {
            return Err(format!("unexpected gateway response: {response}"));
        }
        let log = read_text(&home.join("logs").join("nexcabd.log"));
        if !log.contains("task_count_after_join=0") {
            return Err(format!("tasks not collected: {log}"));
        }
        let timing = probe.check_timing(&stderr, case)?;
        probe.verify_released(case, Some(port))?;
        let restart = probe.restart_verify_same_home(
            case,
            &home,
            Some(port),
            Some(&status_before.node_id),
        )?;
        Ok(format!(
            "exit=0 admin_parallel_node={} gateway_response=200 wall_ms={:.2} {timing} {restart}",
            admin_status_now.node_id,
            wall.as_secs_f64() * 1000.0
        ))
    })();
    drop(child);
    probe.cleanup_home(&home, case);
    result
}

fn case_gateway_long_stream(probe: &mut Probe) -> ProbeResult<String> {
    let case = "gateway_long_stream_timeout";
    let upstream = start_upstream(Duration::ZERO, true)?;
    let port = free_port()?;
    let service = service_toml(
        "Svc",
        &[("api", "/svc/", &format!("http://{}/", upstream.addr))],
    );
    let home = probe.setup_home(case, Some(port), &[("svc", &service)])?;
    let mut child = probe.spawn_daemon(case, &home, false)?;
    let result = (|| -> ProbeResult<String> {
        probe.wait_ready(&home, &mut child, Duration::from_secs(10))?;
        let status_before = admin_status()?;
        let gateway: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let accepted = Arc::clone(&upstream.accepted);
        let _stream_thread = thread::spawn(move || {
            let mut stream = match TcpStream::connect_timeout(&gateway, Duration::from_secs(2)) {
                Ok(stream) => stream,
                Err(_) => return,
            };
            let _ = stream.write_all(
                b"GET /api/svc/stream HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
            );
            let mut sink = [0u8; 512];
            loop {
                match stream.read(&mut sink) {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        });
        wait_accepted(&accepted, Duration::from_secs(3))?;
        let started = Instant::now();
        send_console_event(CTRL_BREAK_EVENT, child.pid)?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "daemon did not exit on long stream".to_owned())?;
        let wall = started.elapsed();
        let stderr = child.stderr_text();
        if code == 0 {
            return Err(format!("expected nonzero, got 0; stderr={stderr}"));
        }
        let log = read_text(&home.join("logs").join("nexcabd.log"));
        if !log.contains("gateway shutdown budget:") {
            return Err(format!("missing budget diagnostic: {log}"));
        }
        let budget_line = log
            .lines()
            .find(|line| line.contains("gateway shutdown budget:"))
            .unwrap_or("");
        if !budget_line.contains("drain_timed_out=true")
            || !budget_line.contains("aborted=")
            || !(budget_line.contains("failures=drain_timeout")
                || budget_line.contains("drain_timeout"))
        {
            return Err(format!("missing drain timeout failure: {budget_line}"));
        }
        let timing = probe.check_timing_strict(&stderr, case, false)?;
        probe.verify_released(case, Some(port))?;
        let restart = probe.restart_verify_same_home(
            case,
            &home,
            Some(port),
            Some(&status_before.node_id),
        )?;
        Ok(format!(
            "exit={code} wall_ms={:.2} {timing} {restart} budget={}",
            wall.as_secs_f64() * 1000.0,
            budget_line.trim()
        ))
    })();
    drop(child);
    probe.cleanup_home(&home, case);
    result
}

fn case_repeat_break(probe: &mut Probe) -> ProbeResult<String> {
    let case = "repeat_break";
    let upstream = start_upstream(Duration::from_millis(60), false)?;
    let port = free_port()?;
    let service = service_toml(
        "Svc",
        &[("api", "/svc/", &format!("http://{}/", upstream.addr))],
    );
    let home = probe.setup_home(case, Some(port), &[("svc", &service)])?;
    let mut child = probe.spawn_daemon(case, &home, false)?;
    let result = (|| -> ProbeResult<String> {
        probe.wait_ready(&home, &mut child, Duration::from_secs(10))?;
        let status_before = admin_status()?;
        let gateway: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let accepted = Arc::clone(&upstream.accepted);
        let get_thread =
            thread::spawn(move || http_get(gateway, "/api/svc/x", Duration::from_secs(3)));
        wait_accepted(&accepted, Duration::from_secs(3))?;
        let started = Instant::now();
        send_console_event(CTRL_BREAK_EVENT, child.pid)?;
        thread::sleep(Duration::from_millis(10));
        let second = send_console_event(CTRL_BREAK_EVENT, child.pid);
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "daemon did not exit after repeated break".to_owned())?;
        let wall = started.elapsed();
        let first_response = get_thread
            .join()
            .map_err(|_| "gateway client thread panicked".to_owned())?
            .map_err(|e| format!("gateway client failed: {e}"))?;
        let stderr = child.stderr_text();
        if second.is_err() {
            return Err(format!(
                "second GenerateConsoleCtrlEvent failed: {:?} stderr={stderr}",
                second.err()
            ));
        }
        if code != 0 {
            return Err(format!("exit={code} stderr={stderr}"));
        }
        if !first_response.starts_with("HTTP/1.1 200 OK") {
            return Err(format!("unexpected gateway response: {first_response}"));
        }
        let calls = handler_calls_from_stderr(&stderr)
            .ok_or_else(|| format!("missing handler_calls: {stderr}"))?;
        if calls != 2 {
            return Err(format!("expected two handler callbacks, got {calls}"));
        }
        let log = read_text(&home.join("logs").join("nexcabd.log"));
        let sequence_count = log
            .lines()
            .filter(|line| line.contains("gateway shutdown sequence:"))
            .count();
        let close_count = log
            .lines()
            .filter(|line| line.contains("shutdown: closing storage and log"))
            .count();
        if sequence_count != 1 || close_count != 1 {
            return Err(format!(
                "expected single finalize sequence={sequence_count} close={close_count}"
            ));
        }
        let timing = probe.check_timing(&stderr, case)?;
        probe.verify_released(case, Some(port))?;
        let restart = probe.restart_verify_same_home(
            case,
            &home,
            Some(port),
            Some(&status_before.node_id),
        )?;
        Ok(format!(
            "exit=0 handler_calls=2 sequences=1 single_t0_single_finalize=true wall_ms={:.2} {timing} {restart}",
            wall.as_secs_f64() * 1000.0
        ))
    })();
    drop(child);
    probe.cleanup_home(&home, case);
    result
}

fn case_gateway_panic_blocked_admin(probe: &mut Probe) -> ProbeResult<String> {
    let case = "gateway_panic_blocked_admin";
    let port = free_port()?;
    let home = probe.setup_home(case, Some(port), &[])?;
    let trigger = probe.artifact(case, "trigger");
    if trigger.exists() {
        let _ = std::fs::remove_file(&trigger);
    }
    let result = (|| -> ProbeResult<String> {
        let mut child =
            probe.spawn_driver(case, &home, None, None, Some(&trigger), None, None, false)?;
        probe.wait_ready(&home, &mut child, Duration::from_secs(10))?;
        let status_before = admin_status()?;
        let blocked = blocked_admin_client()?;
        thread::sleep(Duration::from_millis(60));
        write_file(&trigger, "panic")?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "driver did not exit after gateway panic".to_owned())?;
        let stderr = child.stderr_text();
        if code == 0 {
            return Err(format!("expected nonzero, got 0; stderr={stderr}"));
        }
        let log = read_text(&home.join("logs").join("nexcabd.log"));
        if !log.contains("gateway shutdown budget:")
            || !log.contains("first_cause=gateway_panic")
            || !log.contains("task_count_after_join=0")
        {
            return Err(format!("missing gateway panic diagnostics: {log}"));
        }
        drop(blocked);
        probe.verify_released(case, Some(port))?;
        let restart = probe.restart_verify_same_home(
            case,
            &home,
            Some(port),
            Some(&status_before.node_id),
        )?;
        Ok(format!(
            "exit={code} blocked_admin_woken=true first_cause=gateway_panic {restart} detail={}",
            stderr.trim().replace('\n', " | ")
        ))
    })();
    probe.cleanup_home(&home, case);
    result
}

fn case_admin_wait_error_fault(probe: &mut Probe) -> ProbeResult<String> {
    let case = "admin_wait_error_fault";
    let port = free_port()?;
    let home = probe.setup_home(case, Some(port), &[])?;
    let result = (|| -> ProbeResult<String> {
        let mut child = probe.spawn_driver(
            case,
            &home,
            None,
            None,
            None,
            Some("admin_wait_error"),
            None,
            false,
        )?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "driver did not exit after injected admin wait error".to_owned())?;
        let stderr = child.stderr_text();
        if code == 0 {
            return Err(format!("expected nonzero, got 0; stderr={stderr}"));
        }
        let log = read_text(&home.join("logs").join("nexcabd.log"));
        if !log.contains("injected administrator IPC wait failure")
            || !log.contains("first_cause=admin_failure")
            || !log.contains("failures=admin")
        {
            return Err(format!("missing admin failure diagnostics: {log}"));
        }
        let expected = node_id_from_log(&home)
            .ok_or_else(|| format!("missing pre-stop identity in log: {log}"))?;
        probe.verify_released(case, Some(port))?;
        let restart = probe.restart_verify_same_home(case, &home, Some(port), Some(&expected))?;
        Ok(format!(
            "fault=admin_wait_error exit={code} first_cause=admin_failure failures=admin {restart} detail={}",
            stderr.trim().replace('\n', " | ")
        ))
    })();
    probe.cleanup_home(&home, case);
    result
}

fn case_budget_injection(
    probe: &mut Probe,
    case: &str,
    fault: &str,
    expected_name: &str,
) -> ProbeResult<String> {
    let port = free_port()?;
    let home = probe.setup_home(case, Some(port), &[])?;
    let result = (|| -> ProbeResult<String> {
        let mut child =
            probe.spawn_driver(case, &home, None, None, None, Some(fault), None, false)?;
        probe.wait_ready(&home, &mut child, Duration::from_secs(10))?;
        thread::sleep(Duration::from_millis(50));
        send_console_event(CTRL_BREAK_EVENT, child.pid)?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "driver did not exit after fault injection".to_owned())?;
        let stderr = child.stderr_text();
        if code == 0 {
            return Err(format!("expected nonzero, got 0; stderr={stderr}"));
        }
        let log = read_text(&home.join("logs").join("nexcabd.log"));
        let expected_id = node_id_from_log(&home)
            .ok_or_else(|| format!("missing pre-stop identity in log: {log}"))?;
        probe.verify_released(case, Some(port))?;
        let restart =
            probe.restart_verify_same_home(case, &home, Some(port), Some(&expected_id))?;
        if expected_name == "total_budget" {
            if !stderr.contains("gateway shutdown budget:")
                || !stderr.contains("shutdown exceeded total budget")
            {
                return Err(format!("missing stderr total-budget diagnostic: {stderr}"));
            }
            let line = stderr
                .lines()
                .find(|line| line.contains("shutdown exceeded total budget"))
                .unwrap_or("");
            return Ok(format!(
                "fault={fault} exit={code} expected_failure=total_budget diagnostic_after_log_close=true {restart} detail={}",
                line.trim()
            ));
        }
        let budget_line = log
            .lines()
            .find(|line| line.contains("gateway shutdown budget:"))
            .ok_or_else(|| format!("missing budget diagnostic: {log}"))?
            .to_owned();
        if !budget_line.contains(expected_name) {
            return Err(format!(
                "expected failure {expected_name} in budget line: {budget_line}"
            ));
        }
        if !stderr.contains("gateway shutdown budget:") {
            return Err(format!("missing stderr budget diagnostic: {stderr}"));
        }
        Ok(format!(
            "fault={fault} exit={code} expected_failure={expected_name} {restart} budget={}",
            budget_line.trim()
        ))
    })();
    probe.cleanup_home(&home, case);
    result
}

fn case_persistence_restart(probe: &mut Probe) -> ProbeResult<String> {
    let case = "persistence_restart";
    let port = free_port()?;
    let pre_service = service_toml("Preloaded", &[("pre", "/pre/", "http://127.0.0.1:9/")]);
    let home = probe.setup_home(case, Some(port), &[("pre", &pre_service)])?;
    let result = (|| -> ProbeResult<String> {
        let mut child = probe.spawn_daemon(case, &home, false)?;
        probe.wait_ready(&home, &mut child, Duration::from_secs(10))?;
        let status_before = admin_status()?;
        let endpoint = AdminEndpoint::default_for_user().map_err(|e| e.to_string())?;
        let mut client = AdminClient::connect(&endpoint).map_err(|e| format!("connect: {e}"))?;
        let web_toml = service_toml("Web", &[("api", "/api/", "http://127.0.0.1:9/")]);
        let change = client
            .service_add("web", &web_toml)
            .map_err(|e| format!("service add: {e}"))?;
        if change.snapshot_version != 1 {
            return Err(format!(
                "expected snapshot version 1 after first confirmed add, got {}",
                change.snapshot_version
            ));
        }
        let invalid = client.service_update("web", "not valid [");
        if invalid.is_ok() {
            return Err("invalid service update unexpectedly succeeded".to_owned());
        }
        let listed = client.service_list().map_err(|e| format!("list: {e}"))?;
        if listed.snapshot_version != change.snapshot_version || listed.groups.len() != 2 {
            return Err(format!(
                "unconfirmed write changed state: version={} groups={}",
                listed.snapshot_version,
                listed.groups.len()
            ));
        }
        let persisted_toml = read_text(&home.join("services").join("web.toml"));
        if persisted_toml != web_toml {
            return Err("failed update changed persisted web.toml".to_owned());
        }
        drop(client);
        send_console_event(CTRL_BREAK_EVENT, child.pid)?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "first daemon did not exit".to_owned())?;
        let stderr = child.stderr_text();
        if code != 0 {
            return Err(format!("first exit={code} stderr={stderr}"));
        }
        let timing = probe.check_timing(&stderr, case)?;
        drop(child);
        probe.verify_released(case, Some(port))?;

        // SQLite integrity + persisted registration checks.
        let sqlite = home.join("data").join("nexcab.sqlite");
        let connection =
            rusqlite::Connection::open(&sqlite).map_err(|e| format!("open sqlite: {e}"))?;
        let integrity: String = connection
            .query_row("PRAGMA integrity_check", [], |row| row.get(0))
            .map_err(|e| format!("integrity_check: {e}"))?;
        if integrity != "ok" {
            return Err(format!("sqlite integrity_check={integrity}"));
        }
        let user_version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .map_err(|e| format!("user_version: {e}"))?;
        if user_version != EXPECTED_SQLITE_USER_VERSION {
            return Err(format!(
                "sqlite user_version={user_version} expected={EXPECTED_SQLITE_USER_VERSION}"
            ));
        }
        drop(connection);

        let mut restart = probe.spawn_daemon(&format!("{case}_restart"), &home, false)?;
        probe.wait_ready(&home, &mut restart, Duration::from_secs(10))?;
        let status_after = admin_status()?;
        if status_after.node_id != status_before.node_id {
            return Err(format!(
                "node identity changed: {} -> {}",
                status_before.node_id, status_after.node_id
            ));
        }
        let mut client2 = AdminClient::connect(&endpoint).map_err(|e| format!("reconnect: {e}"))?;
        let listed_after = client2
            .service_list()
            .map_err(|e| format!("list after: {e}"))?;
        if listed_after.groups.len() != 2
            || !listed_after
                .groups
                .iter()
                .any(|group| group.group_id == "web")
            || !listed_after
                .groups
                .iter()
                .any(|group| group.group_id == "pre")
        {
            return Err(format!(
                "groups missing after restart: {:?}",
                listed_after.groups
            ));
        }
        drop(client2);
        let gateway: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let directory = http_get(gateway, "/api/directory", Duration::from_secs(3))?;
        if !directory.starts_with("HTTP/1.1 200 OK") || !directory.contains("\"group_id\":\"web\"")
        {
            return Err(format!(
                "directory response missing persisted groups: {directory}"
            ));
        }
        send_console_event(CTRL_BREAK_EVENT, restart.pid)?;
        let code2 = restart
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "restart daemon did not exit".to_owned())?;
        let stderr2 = restart.stderr_text();
        if code2 != 0 {
            return Err(format!("restart exit={code2} stderr={stderr2}"));
        }
        let timing2 = probe.check_timing(&stderr2, "persistence_restart2")?;
        drop(restart);
        probe.verify_released(case, Some(port))?;
        Ok(format!(
            "node_id_stable={} same_home_same_port_same_identity=true sqlite_integrity=ok user_version={EXPECTED_SQLITE_USER_VERSION} confirmed_service=web unconfirmed_invalid_unchanged=true restarted=true first_timing=[{timing}] second_timing=[{timing2}]",
            status_after.node_id
        ))
    })();
    probe.cleanup_home(&home, case);
    result
}

fn run_ctrl_c_driver(args: &[String]) -> i32 {
    let mut exe = PathBuf::new();
    let mut home = PathBuf::new();
    let mut stderr_path = PathBuf::new();
    let mut stdout_path = PathBuf::new();
    let mut out_path = PathBuf::new();
    let mut index = 0;
    while index + 1 < args.len() {
        match args[index].as_str() {
            "--exe" => exe = PathBuf::from(&args[index + 1]),
            "--home" => home = PathBuf::from(&args[index + 1]),
            "--stderr" => stderr_path = PathBuf::from(&args[index + 1]),
            "--stdout" => stdout_path = PathBuf::from(&args[index + 1]),
            "--out" => out_path = PathBuf::from(&args[index + 1]),
            _ => {}
        }
        index += 2;
    }
    if let Err(error) = ensure_console() {
        let _ = std::fs::write(&out_path, format!("driver_error={error}\n"));
        return 1;
    }
    let daemon_args = vec!["--home".to_owned(), home.to_string_lossy().into_owned()];
    let mut child = match spawn_child(
        &exe,
        &daemon_args,
        &[],
        &stdout_path,
        &stderr_path,
        CREATE_NEW_PROCESS_GROUP,
    ) {
        Ok(child) => child,
        Err(error) => {
            let _ = std::fs::write(&out_path, format!("driver_error={error}\n"));
            return 1;
        }
    };
    // Wait ready using the same admin/log signals.
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let log = read_text(&home.join("logs").join("nexcabd.log"));
        if log.contains("gateway listening: http://")
            && log.contains("admin endpoint listening: ")
            && admin_ping().is_ok()
        {
            break;
        }
        if let Some(code) = child.exited() {
            let _ = std::fs::write(
                &out_path,
                format!(
                    "driver_error=daemon exited before ready code={code} stderr={}\n",
                    child.stderr_text().replace('\n', " | ")
                ),
            );
            return 1;
        }
        if Instant::now() >= deadline {
            let _ = std::fs::write(&out_path, "driver_error=ready timeout\n");
            return 1;
        }
        thread::sleep(Duration::from_millis(20));
    }
    let node_id = match admin_status() {
        Ok(status) => status.node_id,
        Err(error) => {
            let _ = std::fs::write(&out_path, format!("driver_error=status failed: {error}\n"));
            return 1;
        }
    };
    let started = Instant::now();
    let sent = send_console_event(CTRL_C_EVENT, 0);
    let wall = started.elapsed();
    let code = child.wait(Duration::from_secs(5));
    let result = format!(
        "event_ok={}\nevent_error={}\ndaemon_exit={}\nnode_id={node_id}\nwall_ms={:.2}\n",
        sent.is_ok(),
        sent.as_ref()
            .err()
            .map(String::as_str)
            .unwrap_or("")
            .replace('\n', " | "),
        code.unwrap_or(-1),
        wall.as_secs_f64() * 1000.0
    );
    let _ = std::fs::write(&out_path, result);
    if sent.is_ok() && code == Some(0) {
        0
    } else {
        1
    }
}

fn case_ctrl_c(probe: &mut Probe) -> ProbeResult<String> {
    let case = "idle_ctrl_c";
    let port = free_port()?;
    let home = probe.setup_home(case, Some(port), &[])?;
    let result = (|| -> ProbeResult<String> {
        let out = probe.artifact(case, "driver.txt");
        let daemon_stderr = probe.artifact(case, "daemon.stderr.log");
        let daemon_stdout = probe.artifact(case, "daemon.stdout.log");
        let driver_stdout = probe.artifact(case, "driver.stdout.log");
        let driver_stderr = probe.artifact(case, "driver.stderr.log");
        let exe = std::env::current_exe().map_err(|e| format!("current exe: {e}"))?;
        let args = vec![
            "ctrl-c-driver".to_owned(),
            "--exe".to_owned(),
            probe
                .bin_dir
                .join("nexcabd.exe")
                .to_string_lossy()
                .into_owned(),
            "--home".to_owned(),
            home.to_string_lossy().into_owned(),
            "--stderr".to_owned(),
            daemon_stderr.to_string_lossy().into_owned(),
            "--stdout".to_owned(),
            daemon_stdout.to_string_lossy().into_owned(),
            "--out".to_owned(),
            out.to_string_lossy().into_owned(),
        ];
        let mut driver = spawn_child(
            &exe,
            &args,
            &[],
            &driver_stdout,
            &driver_stderr,
            CREATE_NEW_CONSOLE,
        )?;
        let driver_code = driver
            .wait(Duration::from_secs(15))
            .ok_or_else(|| "ctrl-c driver did not exit".to_owned())?;
        let driver_result = read_text(&out);
        let stderr = read_text(&daemon_stderr);
        if driver_code != 0 || !driver_result.contains("event_ok=true") {
            return Err(format!(
                "ctrl-c driver failed code={driver_code} result={driver_result} driver_stderr={}",
                read_text(&driver_stderr)
            ));
        }
        if !driver_result.contains("daemon_exit=0") {
            return Err(format!(
                "CTRL_C not honored (inherited ignore?): {driver_result} daemon_stderr={stderr}"
            ));
        }
        let expected_id = driver_result
            .lines()
            .find_map(|line| line.strip_prefix("node_id="))
            .map(str::trim)
            .filter(|value| value.len() == 64)
            .ok_or_else(|| format!("ctrl-c driver did not report node_id: {driver_result}"))?;
        let calls = handler_calls_from_stderr(&stderr)
            .ok_or_else(|| format!("missing handler_calls: {stderr}"))?;
        if calls < 1 {
            return Err(format!("handler_calls={calls}"));
        }
        let timing = probe.check_timing(&stderr, case)?;
        let wall_line = driver_result
            .lines()
            .find(|line| line.starts_with("wall_ms="))
            .unwrap_or("wall_ms=?");
        probe.verify_released(case, Some(port))?;
        let restart = probe.restart_verify_same_home(case, &home, Some(port), Some(expected_id))?;
        Ok(format!(
            "exit=0 independent_console=true ctrl_c_not_ignored=true handler_calls={calls} {wall_line} {timing} {restart}"
        ))
    })();
    probe.cleanup_home(&home, case);
    result
}

fn case_pending_read_stage(probe: &mut Probe, half_body: bool) -> ProbeResult<String> {
    let case = if half_body {
        "pending_half_body_read_stage"
    } else {
        "pending_half_header_read_stage"
    };
    let port = free_port()?;
    let home = probe.setup_home(case, Some(port), &[])?;
    let evidence = probe.artifact(case, "pending-events.log");
    if evidence.exists() {
        let _ = std::fs::remove_file(&evidence);
    }
    let mut child =
        probe.spawn_driver(case, &home, None, None, None, None, Some(&evidence), false)?;
    let result = (|| -> ProbeResult<String> {
        probe.wait_ready(&home, &mut child, Duration::from_secs(10))?;
        let status_before = admin_status()?;
        let start_line = evidence_lines(&evidence).len();
        let mut client = RawPipe::connect()?;
        if half_body {
            let frame = encoded_frame(AdminRequestBody::Status)?;
            client.write_all_bytes(&frame[..5])?;
        } else {
            client.write_all_bytes(&[0u8, 0u8])?;
        }
        let (id, requested, pending_index) =
            wait_pending_event(&evidence, "read", start_line, Duration::from_secs(3))?;
        if requested == 0 {
            return Err(format!("pending read requested=0 id={id}"));
        }
        assert_no_resolution_yet(&evidence, id, "read")?;
        let started = Instant::now();
        send_console_event(CTRL_BREAK_EVENT, child.pid)?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "driver did not exit after pending read stop".to_owned())?;
        let wall = started.elapsed();
        let stderr = child.stderr_text();
        if code != 0 {
            return Err(format!("exit={code} stderr={stderr}"));
        }
        let timing = probe.check_timing(&stderr, case)?;
        let (final_code, confirmed_index, released_index) =
            wait_event_resolution(&evidence, id, "read", pending_index, Duration::from_secs(2))?;
        if final_code != 995 {
            return Err(format!(
                "pending read id={id} cancel final_code={final_code} != 995"
            ));
        }
        drop(client);
        probe.verify_released(case, Some(port))?;
        let restart = probe.restart_verify_same_home(
            case,
            &home,
            Some(port),
            Some(&status_before.node_id),
        )?;
        Ok(format!(
            "direct_stage=actual_server_read_pending op_id={id} kind=read requested_bytes={requested} pending_line={pending_index} confirmed_final_code={final_code} confirmed_line={confirmed_index} released_line={released_index} exit=0 wall_ms={:.2} {timing} {restart}",
            wall.as_secs_f64() * 1000.0
        ))
    })();
    drop(child);
    probe.cleanup_home(&home, case);
    result
}

fn case_pending_write_stage(probe: &mut Probe) -> ProbeResult<String> {
    let case = "pending_response_write_stage";
    let port = free_port()?;
    let home = large_service_list_home(probe, case, port)?;
    let evidence = probe.artifact(case, "pending-events.log");
    if evidence.exists() {
        let _ = std::fs::remove_file(&evidence);
    }
    let mut child =
        probe.spawn_driver(case, &home, None, None, None, None, Some(&evidence), false)?;
    let result = (|| -> ProbeResult<String> {
        probe.wait_ready(&home, &mut child, Duration::from_secs(10))?;
        let status_before = admin_status()?;
        let start_line = evidence_lines(&evidence).len();
        let frame = encoded_frame(AdminRequestBody::ServiceList)?;
        let mut pipelined = Vec::new();
        for _ in 0..12 {
            pipelined.extend_from_slice(&frame);
        }
        let mut client = RawPipe::connect()?;
        client.write_all_bytes(&pipelined)?;
        let (id, requested, pending_index) =
            wait_pending_event(&evidence, "write", start_line, Duration::from_secs(3))?;
        if requested == 0 {
            return Err(format!("pending write requested=0 id={id}"));
        }
        assert_no_resolution_yet(&evidence, id, "write")?;
        let started = Instant::now();
        send_console_event(CTRL_BREAK_EVENT, child.pid)?;
        let code = child
            .wait(Duration::from_secs(5))
            .ok_or_else(|| "driver did not exit after pending write stop".to_owned())?;
        let wall = started.elapsed();
        let stderr = child.stderr_text();
        if code != 0 {
            return Err(format!("exit={code} stderr={stderr}"));
        }
        let timing = probe.check_timing(&stderr, case)?;
        let (final_code, confirmed_index, released_index) = wait_event_resolution(
            &evidence,
            id,
            "write",
            pending_index,
            Duration::from_secs(2),
        )?;
        if final_code != 995 {
            return Err(format!(
                "pending write id={id} cancel final_code={final_code} != 995"
            ));
        }
        drop(client);
        probe.verify_released(case, Some(port))?;
        let restart = probe.restart_verify_same_home(
            case,
            &home,
            Some(port),
            Some(&status_before.node_id),
        )?;
        Ok(format!(
            "direct_stage=actual_server_write_pending op_id={id} kind=write requested_bytes={requested} pending_line={pending_index} confirmed_final_code={final_code} confirmed_line={confirmed_index} released_line={released_index} exit=0 wall_ms={:.2} {timing} {restart}",
            wall.as_secs_f64() * 1000.0
        ))
    })();
    drop(child);
    probe.cleanup_home(&home, case);
    result
}

fn run_named<F: FnOnce(&mut Probe) -> ProbeResult<String>>(probe: &mut Probe, name: &str, f: F) {
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(probe)));
    match outcome {
        Ok(result) => probe.record(name, result),
        Err(payload) => {
            let message = payload
                .downcast_ref::<&str>()
                .copied()
                .or_else(|| payload.downcast_ref::<String>().map(String::as_str))
                .unwrap_or("unknown panic");
            probe.failed += 1;
            probe.emit(format!("CASE {name} FAIL panic={message}"));
        }
    }
}

const USAGE: &str = "\
Usage: nexcab-win-stop-probe --bin-dir <DIR> --child-exe <FILE> --work <DIR> --artifacts <DIR> [--only <FILTER>]

Runs the native Windows graceful-shutdown probe cases.

Options:
  --bin-dir <DIR>     Existing directory containing nexcabd.exe (required)
  --child-exe <FILE>  Existing test binary containing
                      app::windows_tests::child_driver (required)
  --work <DIR>        New working directory; must not already exist (required)
  --artifacts <DIR>   New artifacts directory; must not already exist (required)
  --only <FILTER>     Run only cases whose name contains FILTER
  -h, --help          Show this help and exit without touching the disk

The probe never reuses, deletes, or overwrites pre-existing --work,
--artifacts, home, or barrier directories.";

struct ProbeOptions {
    bin_dir: PathBuf,
    child_exe: PathBuf,
    work: PathBuf,
    artifacts: PathBuf,
    only: Option<String>,
}

enum ParsedInvocation {
    Help,
    Options(ProbeOptions),
}

fn path_entry_exists(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok()
}

fn set_path(slot: &mut Option<PathBuf>, flag: &str, value: &str) -> ProbeResult<()> {
    if slot.is_some() {
        return Err(format!("duplicate argument: {flag}"));
    }
    *slot = Some(PathBuf::from(value));
    Ok(())
}

fn parse_probe_args(args: &[String]) -> ProbeResult<ParsedInvocation> {
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        return Ok(ParsedInvocation::Help);
    }
    let mut bin_dir: Option<PathBuf> = None;
    let mut child_exe: Option<PathBuf> = None;
    let mut work: Option<PathBuf> = None;
    let mut artifacts: Option<PathBuf> = None;
    let mut only: Option<String> = None;
    let mut index = 0usize;
    while index < args.len() {
        let flag = args[index].as_str();
        if !matches!(
            flag,
            "--bin-dir" | "--child-exe" | "--work" | "--artifacts" | "--only"
        ) {
            return Err(format!("unknown argument: {flag}"));
        }
        let value = args
            .get(index + 1)
            .ok_or_else(|| format!("missing value for {flag}"))?;
        if value.is_empty() || value.starts_with('-') {
            return Err(format!("missing value for {flag}"));
        }
        match flag {
            "--bin-dir" => set_path(&mut bin_dir, flag, value)?,
            "--child-exe" => set_path(&mut child_exe, flag, value)?,
            "--work" => set_path(&mut work, flag, value)?,
            "--artifacts" => set_path(&mut artifacts, flag, value)?,
            "--only" => {
                if only.is_some() {
                    return Err("duplicate argument: --only".to_owned());
                }
                only = Some(value.clone());
            }
            _ => unreachable!(),
        }
        index += 2;
    }
    let require_path = |slot: Option<PathBuf>, flag: &str| -> ProbeResult<PathBuf> {
        slot.ok_or_else(|| format!("missing required argument: {flag}"))
    };
    Ok(ParsedInvocation::Options(ProbeOptions {
        bin_dir: require_path(bin_dir, "--bin-dir")?,
        child_exe: require_path(child_exe, "--child-exe")?,
        work: require_path(work, "--work")?,
        artifacts: require_path(artifacts, "--artifacts")?,
        only,
    }))
}

fn validate_probe_paths(options: &ProbeOptions) -> ProbeResult<()> {
    if options.work == options.artifacts {
        return Err("--work and --artifacts must be different directories".to_owned());
    }
    if !options.bin_dir.is_dir() {
        return Err(format!(
            "--bin-dir is not an existing directory: {}",
            options.bin_dir.display()
        ));
    }
    if !options.child_exe.is_file() {
        return Err(format!(
            "--child-exe is not an existing file: {}",
            options.child_exe.display()
        ));
    }
    if path_entry_exists(&options.work) {
        return Err(format!(
            "--work must be a new directory and must not already exist: {}",
            options.work.display()
        ));
    }
    if path_entry_exists(&options.artifacts) {
        return Err(format!(
            "--artifacts must be a new directory and must not already exist: {}",
            options.artifacts.display()
        ));
    }
    Ok(())
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("ctrl-c-driver") {
        std::process::exit(run_ctrl_c_driver(&args[2..]));
    }
    let options = match parse_probe_args(&args[1..]) {
        Ok(ParsedInvocation::Help) => {
            println!("{USAGE}");
            return;
        }
        Ok(ParsedInvocation::Options(options)) => options,
        Err(error) => {
            eprintln!("error: {error}\n\n{USAGE}");
            std::process::exit(2);
        }
    };
    if let Err(error) = validate_probe_paths(&options) {
        eprintln!("error: {error}\n\n{USAGE}");
        std::process::exit(2);
    }
    if let Err(error) = ensure_console() {
        eprintln!("probe console setup failed: {error}");
        std::process::exit(2);
    }
    if let Err(error) = std::fs::create_dir_all(&options.work) {
        eprintln!("create work dir: {error}");
        std::process::exit(2);
    }
    if let Err(error) = std::fs::create_dir_all(&options.artifacts) {
        eprintln!("create artifacts dir: {error}");
        std::process::exit(2);
    }
    let ProbeOptions {
        bin_dir,
        child_exe,
        work,
        artifacts,
        only,
    } = options;
    let mut probe = Probe {
        work,
        bin_dir,
        child_exe,
        artifacts,
        lines: Vec::new(),
        failed: 0,
        passed: 0,
        cleanup_notes: Vec::new(),
    };
    let run = |probe: &mut Probe, name: &str, f: &dyn Fn(&mut Probe)| {
        if only.as_deref().is_none_or(|filter| name.contains(filter)) {
            f(probe);
        }
    };
    run(&mut probe, "startup_no_console", &|p| {
        run_named(p, "startup_no_console", case_no_console)
    });
    run(&mut probe, "startup_bind_conflict", &|p| {
        run_named(p, "startup_bind_conflict", case_bind_conflict)
    });
    run(&mut probe, "startup_refresh_failure", &|p| {
        run_named(p, "startup_refresh_failure_first", |p| {
            case_refresh_failure(p, "first", "first_log_flush")
        });
        run_named(p, "startup_refresh_failure_second", |p| {
            case_refresh_failure(p, "second", "second_log_flush")
        });
    });
    run(&mut probe, "startup_barrier_registered", &|p| {
        run_named(p, "startup_barrier_registered", |p| {
            case_barrier(
                p,
                "startup_barrier_registered",
                "registered",
                free_port()?,
                true,
                30,
                false,
            )
        })
    });
    run(&mut probe, "startup_barrier_initialize", &|p| {
        run_named(p, "startup_barrier_initialize", |p| {
            case_barrier(
                p,
                "startup_barrier_initialize",
                "initialize",
                free_port()?,
                true,
                140,
                false,
            )
        })
    });
    run(&mut probe, "startup_barrier_bound", &|p| {
        run_named(p, "startup_barrier_bound", |p| {
            case_barrier(
                p,
                "startup_barrier_bound",
                "bound",
                free_port()?,
                true,
                30,
                false,
            )
        })
    });
    run(&mut probe, "startup_barrier_ready_wait", &|p| {
        run_named(p, "startup_barrier_ready_wait", |p| {
            case_barrier(
                p,
                "startup_barrier_ready_wait",
                "ready_wait",
                free_port()?,
                true,
                30,
                false,
            )
        })
    });
    run(&mut probe, "startup_barrier_between_flushes", &|p| {
        run_named(p, "startup_barrier_between_flushes", |p| {
            case_barrier(
                p,
                "startup_barrier_between_flushes",
                "between_flushes",
                free_port()?,
                true,
                30,
                true,
            )
        })
    });
    run(&mut probe, "startup_barrier_ready_handshake", &|p| {
        run_named(p, "startup_barrier_ready_handshake", |p| {
            case_barrier(
                p,
                "startup_barrier_ready_handshake",
                "ready_handshake",
                free_port()?,
                true,
                30,
                false,
            )
        })
    });
    run(&mut probe, "idle_break", &|p| {
        run_named(p, "idle_break", case_idle_break)
    });
    run(&mut probe, "idle_ctrl_c", &|p| {
        run_named(p, "idle_ctrl_c", case_ctrl_c)
    });
    run(&mut probe, "admin_incomplete", &|p| {
        run_named(p, "admin_incomplete_header", |p| {
            case_admin_incomplete(p, false)
        });
        run_named(p, "admin_incomplete_body", |p| {
            case_admin_incomplete(p, true)
        });
    });
    run(&mut probe, "admin_normal_controls", &|p| {
        run_named(p, "admin_normal_controls", case_admin_normal_controls)
    });
    run(&mut probe, "admin_active_request_stop", &|p| {
        run_named(
            p,
            "admin_active_request_stop",
            case_admin_active_request_stop,
        )
    });
    run(&mut probe, "admin_unread_response_stop", &|p| {
        run_named(
            p,
            "admin_unread_response_stop",
            case_admin_unread_response_stop,
        )
    });
    run(&mut probe, "admin_legal_write_unconfirmed", &|p| {
        run_named(
            p,
            "admin_legal_write_unconfirmed_new",
            case_admin_legal_write_unconfirmed_new,
        );
        run_named(
            p,
            "admin_legal_write_unconfirmed_old",
            case_admin_legal_write_unconfirmed_old,
        );
    });
    run(&mut probe, "pending_stage_evidence", &|p| {
        run_named(p, "pending_half_header_read_stage", |p| {
            case_pending_read_stage(p, false)
        });
        run_named(p, "pending_half_body_read_stage", |p| {
            case_pending_read_stage(p, true)
        });
        run_named(p, "pending_response_write_stage", case_pending_write_stage);
    });
    run(&mut probe, "gateway_active_stream", &|p| {
        run_named(p, "gateway_active_stream", case_gateway_active_stream)
    });
    run(&mut probe, "gateway_long_stream_timeout", &|p| {
        run_named(p, "gateway_long_stream_timeout", case_gateway_long_stream)
    });
    run(&mut probe, "repeat_break", &|p| {
        run_named(p, "repeat_break", case_repeat_break)
    });
    run(&mut probe, "gateway_panic_blocked_admin", &|p| {
        run_named(
            p,
            "gateway_panic_blocked_admin",
            case_gateway_panic_blocked_admin,
        )
    });
    run(&mut probe, "admin_wait_error_fault", &|p| {
        run_named(p, "admin_wait_error_fault", case_admin_wait_error_fault)
    });
    run(&mut probe, "budget_injection", &|p| {
        run_named(p, "budget_task_collection_timeout", |p| {
            case_budget_injection(
                p,
                "budget_task_collection_timeout",
                "task_collection_timeout",
                "task_collect_timeout",
            )
        });
        run_named(p, "budget_thread_target", |p| {
            case_budget_injection(p, "budget_thread_target", "join_delay", "thread_target")
        });
        run_named(p, "budget_total_release", |p| {
            case_budget_injection(p, "budget_total_release", "release_delay", "total_budget")
        });
    });
    run(&mut probe, "persistence_restart", &|p| {
        run_named(p, "persistence_restart", case_persistence_restart)
    });

    // Final residue checks for this probe's own artifacts.
    match admin_ping() {
        Err(AdminError::Ipc(IpcError::NotRunning)) => {
            probe.emit("CLEANUP admin_endpoint_absent=true".to_owned());
        }
        other => {
            probe.emit(format!(
                "CLEANUP admin_endpoint_absent=false detail={other:?}"
            ));
            probe.failed += 1;
        }
    }
    let homes_dir = probe.work.join("homes");
    let remaining_homes = std::fs::read_dir(&homes_dir)
        .map(|entries| entries.filter_map(|e| e.ok()).count())
        .unwrap_or(0);
    probe.emit(format!("CLEANUP remaining_homes={remaining_homes}"));
    if remaining_homes > 0 {
        probe.failed += 1;
    }
    for note in std::mem::take(&mut probe.cleanup_notes) {
        probe.emit(format!("CLEANUP {note}"));
    }
    let result_line = if probe.failed == 0 {
        format!("RESULT PASS cases={}", probe.passed)
    } else {
        format!(
            "RESULT FAIL passed={} failed={}",
            probe.passed, probe.failed
        )
    };
    probe.emit(result_line);
    let out_path = probe.artifacts.join("run-all.out.log");
    let _ = std::fs::write(&out_path, probe.lines.join("\n") + "\n");
    if probe.failed != 0 {
        std::process::exit(1);
    }
}

#[cfg(test)]
mod args_tests {
    use super::{parse_probe_args, validate_probe_paths, ParsedInvocation, ProbeOptions, USAGE};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new(label: &str) -> Self {
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("clock")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "nexcab-win-stop-args-{label}-{}-{nanos}",
                std::process::id()
            ));
            fs::create_dir_all(&path).expect("create temp root");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn owned(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn parse(values: &[&str]) -> Result<ParsedInvocation, String> {
        parse_probe_args(&owned(values))
    }

    fn fixture(root: &Path) -> (PathBuf, PathBuf) {
        let bin_dir = root.join("bin");
        fs::create_dir_all(&bin_dir).expect("create bin dir");
        let child_exe = root.join("child.exe");
        fs::write(&child_exe, b"placeholder").expect("create child exe");
        (bin_dir, child_exe)
    }

    fn path_str(path: &Path) -> String {
        path.display().to_string()
    }

    #[test]
    fn help_is_detected_without_disk_side_effects() {
        assert!(matches!(parse(&["--help"]), Ok(ParsedInvocation::Help)));
        assert!(matches!(parse(&["-h"]), Ok(ParsedInvocation::Help)));
        assert!(matches!(
            parse(&["--bogus", "--help"]),
            Ok(ParsedInvocation::Help)
        ));
        assert!(USAGE.contains("--child-exe"));
        assert!(USAGE.contains("app::windows_tests::child_driver"));
        assert!(USAGE.contains("must not already exist"));
    }

    #[test]
    fn parser_rejects_unknown_missing_and_duplicate_arguments() {
        let error = match parse(&["--bogus", "value"]) {
            Err(error) => error,
            Ok(_) => panic!("unknown argument accepted"),
        };
        assert!(error.contains("unknown argument"), "{error}");

        let error = match parse(&["--work"]) {
            Err(error) => error,
            Ok(_) => panic!("missing value accepted"),
        };
        assert!(error.contains("missing value"), "{error}");

        let error = match parse(&[
            "--bin-dir",
            "bin",
            "--child-exe",
            "child",
            "--work",
            "--artifacts",
            "artifacts",
        ]) {
            Err(error) => error,
            Ok(_) => panic!("option accepted as value"),
        };
        assert!(error.contains("missing value"), "{error}");

        let error = match parse(&["--bin-dir", "bin", "--work", "work"]) {
            Err(error) => error,
            Ok(_) => panic!("missing required arguments accepted"),
        };
        assert!(error.contains("missing required argument"), "{error}");

        let error = match parse(&[
            "--bin-dir",
            "bin",
            "--bin-dir",
            "other",
            "--child-exe",
            "child",
            "--work",
            "work",
            "--artifacts",
            "artifacts",
        ]) {
            Err(error) => error,
            Ok(_) => panic!("duplicate argument accepted"),
        };
        assert!(error.contains("duplicate argument"), "{error}");

        let parsed = parse(&[
            "--bin-dir",
            "bin",
            "--child-exe",
            "child",
            "--work",
            "work",
            "--artifacts",
            "artifacts",
            "--only",
            "idle",
        ]);
        let options = match parsed {
            Ok(ParsedInvocation::Options(options)) => options,
            other => panic!("unexpected parse result: {}", other.is_ok()),
        };
        assert_eq!(options.bin_dir, PathBuf::from("bin"));
        assert_eq!(options.child_exe, PathBuf::from("child"));
        assert_eq!(options.work, PathBuf::from("work"));
        assert_eq!(options.artifacts, PathBuf::from("artifacts"));
        assert_eq!(options.only.as_deref(), Some("idle"));
    }

    #[test]
    fn validation_rejects_reused_and_invalid_paths_without_modifying_data() {
        let root = TempRoot::new("validation");
        let (bin_dir, child_exe) = fixture(root.path());
        let work = root.path().join("fresh-work");
        let artifacts = root.path().join("fresh-artifacts");
        let options = ProbeOptions {
            bin_dir: bin_dir.clone(),
            child_exe: child_exe.clone(),
            work: work.clone(),
            artifacts: artifacts.clone(),
            only: None,
        };
        assert!(validate_probe_paths(&options).is_ok());
        assert!(!work.exists());
        assert!(!artifacts.exists());

        let old_work = root.path().join("old-work");
        let old_home = old_work.join("homes").join("case");
        fs::create_dir_all(&old_home).expect("create old home");
        let work_sentinel = old_home.join("sentinel.txt");
        fs::write(&work_sentinel, b"keep-work").expect("write sentinel");
        let options = ProbeOptions {
            work: old_work.clone(),
            artifacts: artifacts.clone(),
            ..options
        };
        let error = validate_probe_paths(&options).expect_err("existing work accepted");
        assert!(error.contains("--work must be a new directory"), "{error}");
        assert_eq!(
            fs::read(&work_sentinel).expect("read sentinel"),
            b"keep-work"
        );
        assert!(!artifacts.exists());

        let old_artifacts = root.path().join("old-artifacts");
        fs::create_dir_all(&old_artifacts).expect("create old artifacts");
        let artifact_sentinel = old_artifacts.join("keep.txt");
        fs::write(&artifact_sentinel, b"keep-artifacts").expect("write sentinel");
        let options = ProbeOptions {
            bin_dir: bin_dir.clone(),
            child_exe: child_exe.clone(),
            work: root.path().join("another-work"),
            artifacts: old_artifacts,
            only: None,
        };
        let error = validate_probe_paths(&options).expect_err("existing artifacts accepted");
        assert!(
            error.contains("--artifacts must be a new directory"),
            "{error}"
        );
        assert_eq!(
            fs::read(&artifact_sentinel).expect("read sentinel"),
            b"keep-artifacts"
        );
        assert!(!options.work.exists());

        let same = root.path().join("same-dir");
        let options = ProbeOptions {
            bin_dir: bin_dir.clone(),
            child_exe: child_exe.clone(),
            work: same.clone(),
            artifacts: same,
            only: None,
        };
        let error = validate_probe_paths(&options).expect_err("same dirs accepted");
        assert!(error.contains("different directories"), "{error}");

        let options = ProbeOptions {
            bin_dir: root.path().join("absent-bin"),
            child_exe: child_exe.clone(),
            work: root.path().join("work-a"),
            artifacts: root.path().join("artifacts-a"),
            only: None,
        };
        assert!(validate_probe_paths(&options).is_err());

        let options = ProbeOptions {
            bin_dir,
            child_exe: root.path().join("absent-child.exe"),
            work: root.path().join("work-b"),
            artifacts: root.path().join("artifacts-b"),
            only: None,
        };
        assert!(validate_probe_paths(&options).is_err());

        let _ = path_str(child_exe.as_path());
    }
}

#[cfg(test)]
mod timing_tests {
    use super::{check_timing_values, parse_timing_ms};

    const PREFIX: &str = "nexcabd: shutdown timing: ";
    const SUFFIX: &str = " handler_calls=1 request_to_observe_ms=20";

    fn line(gateway: Option<&str>, admin: &str, storage: &str, released: &str) -> String {
        let mut fields = Vec::new();
        if let Some(value) = gateway {
            fields.push(format!("gateway_observed_at_t0={value}"));
        }
        fields.push("tasks_collected_at_t0=Some(1.0ms)".to_owned());
        fields.push("join_returned_at_t0=2.0ms".to_owned());
        fields.push(format!("admin_released_at_t0={admin}"));
        fields.push(format!("storage_started_at_t0={storage}"));
        fields.push(format!("released_at_t0={released}"));
        format!("{PREFIX}{}{SUFFIX}", fields.join(" "))
    }

    #[test]
    fn released_field_is_parsed_exactly_not_from_admin_prefix() {
        let text = line(Some("Some(0.5ms)"), "17.0ms", "18.0ms", "201.0ms");
        assert_eq!(
            parse_timing_ms(&text, "admin_released_at_t0"),
            Some(Some(17.0))
        );
        assert_eq!(parse_timing_ms(&text, "released_at_t0"), Some(Some(201.0)));
        assert!(check_timing_values(&text, "regression", true).is_ok());
    }

    #[test]
    fn each_release_stage_enforces_its_budget() {
        let runtime_overrun = line(Some("Some(0.5ms)"), "17.0ms", "201.0ms", "202.0ms");
        let error = check_timing_values(&runtime_overrun, "runtime", true)
            .expect_err("storage cannot start after the runtime deadline");
        assert!(error.contains("storage=201.00"), "{error}");

        let storage_overrun = line(Some("Some(0.5ms)"), "17.0ms", "18.0ms", "2.019s");
        let error = check_timing_values(&storage_overrun, "storage", true)
            .expect_err("storage has its own close deadline");
        assert!(error.contains("released=2019.00"), "{error}");
    }

    #[test]
    fn missing_or_none_gateway_must_fail() {
        let missing = line(None, "17.0ms", "18.0ms", "19.0ms");
        let error =
            check_timing_values(&missing, "regression", true).expect_err("missing G must fail");
        assert!(error.contains("gateway_observed_at_t0"), "{error}");
        let none = line(Some("None"), "17.0ms", "18.0ms", "19.0ms");
        let error = check_timing_values(&none, "regression", true).expect_err("None G must fail");
        assert!(error.contains("gateway_observed_at_t0 is None"), "{error}");
    }
}
