use std::{
    collections::BTreeSet,
    fs::OpenOptions,
    net::{Ipv4Addr, Ipv6Addr},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        },
    },
    process::Child,
};

use super::*;

const UNIT: &str = "nexcab.service";
const RUNTIME_ENV: &str = "XDG_RUNTIME_DIR";
const MANAGER_TIMEOUT: Duration = Duration::from_secs(120);
const CONTROL_TIMEOUT: Duration = Duration::from_secs(60);
const STOP_POLL: Duration = Duration::from_millis(200);

pub(super) fn open_lock(path: &Path, create: bool) -> std::result::Result<File, LockFailure> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() || metadata.nlink() != 1 => {
            return Err(LockFailure::Open(io::Error::other("unsafe lock file")));
        }
        Ok(_) => {}
        Err(error) if create && error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(LockFailure::Open(error)),
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(create)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .mode(0o600)
        .open(path)
        .map_err(LockFailure::Open)?;
    let held = file.metadata().map_err(LockFailure::Open)?;
    let safe = |named: &fs::Metadata| {
        named.is_file()
            && named.nlink() == 1
            && held.dev() == named.dev()
            && held.ino() == named.ino()
    };
    let check = || {
        let named = fs::symlink_metadata(path).map_err(|error| {
            LockFailure::Lock(io::Error::other(format!("lock path changed: {error}")))
        })?;
        if safe(&held) && safe(&named) {
            Ok(())
        } else {
            Err(LockFailure::Open(io::Error::other("unsafe lock file")))
        }
    };
    check()?;
    match file.try_lock() {
        Ok(()) => {}
        Err(fs::TryLockError::WouldBlock) => return Err(LockFailure::Busy),
        Err(fs::TryLockError::Error(error)) => return Err(LockFailure::Lock(error)),
    }
    check()?;
    Ok(file)
}

fn unit_ownership(ctx: &Context) -> Result<&'static str> {
    match fs::symlink_metadata(&ctx.unit_path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok("absent"),
        Err(error) => return Err(error.into()),
        Ok(metadata) if metadata.file_type().is_symlink() => return Ok("symlink"),
        Ok(metadata) if !metadata.is_file() => return Ok("foreign"),
        Ok(_) => {}
    }
    let content = fs::read_to_string(&ctx.unit_path)?;
    let expected = format!(
        "ExecStart=\"{}\" --home \"{}\"",
        executable(&ctx.program_dir, "nexcabd").display(),
        ctx.home.display()
    );
    let commands = content
        .split('\n')
        .filter(|line| line.starts_with("ExecStart="));
    let installer = content
        .split('\n')
        .any(|line| line.starts_with("# Managed by the nexcab installer"));
    Ok(if installer && commands.eq([expected.as_str()]) {
        "owned"
    } else {
        "foreign"
    })
}

fn systemctl(args: &[&str], timeout: Duration) -> io::Result<Output> {
    let mut command = Command::new("systemctl");
    command.arg("--user").args(args);
    run(command, timeout)
}

fn manager_available() -> bool {
    systemctl(&["is-system-running"], MANAGER_TIMEOUT).is_ok_and(|output| output.status.success())
}

fn systemctl_value(args: &[&str], timeout: Duration, success: &[i32]) -> Option<String> {
    let output = systemctl(args, timeout).ok()?;
    if !success.contains(&output.status.code()?) {
        return None;
    }
    Some(String::from_utf8(output.stdout).ok()?.trim().to_owned())
}

pub(super) fn inspect(ctx: &Context) -> Result<Value> {
    let ownership = unit_ownership(ctx)?;
    let managed = ownership == "owned" && manager_available();
    let (mut enabled, mut active) = (None, None);
    if managed {
        enabled = systemctl_value(&["is-enabled", UNIT], MANAGER_TIMEOUT, &[0]);
        active = systemctl_value(&["is-active", UNIT], MANAGER_TIMEOUT, &[0, 3]);
    }
    Ok(json!({
        "unit": ctx.unit_path,
        "ownership": ownership,
        "managed_by_systemd": managed,
        "enabled": enabled.as_deref().unwrap_or("unknown"),
        "active": active.as_deref().unwrap_or("unknown"),
    }))
}

fn require_owned(ctx: &Context) -> Result<()> {
    let ownership = unit_ownership(ctx)?;
    if ownership != "owned" {
        return Err(blocked(format!(
            "the service unit {} is not owned by this installation ({ownership}); refusing to control it",
            ctx.unit_path.display()
        )));
    }
    Ok(())
}

pub(super) fn start_managed(ctx: &Context) -> Result<PathBuf> {
    require_owned(ctx)?;
    if !systemctl(&["start", UNIT], CONTROL_TIMEOUT).is_ok_and(|output| output.status.success()) {
        return Err(blocked("the service could not be started after the switch"));
    }
    Ok(user_runtime())
}

fn user_runtime() -> PathBuf {
    if let Some(environment) = systemctl_value(&["show-environment"], COMMAND_TIMEOUT, &[0])
        && let Some(path) = environment
            .lines()
            .find_map(|line| line.strip_prefix("XDG_RUNTIME_DIR="))
            .map(str::trim)
            .filter(|path| !path.is_empty())
    {
        return PathBuf::from(path);
    }
    // SAFETY: geteuid takes no pointers and always succeeds.
    let uid = unsafe { libc::geteuid() };
    let conventional = Path::new("/run/user").join(uid.to_string());
    if conventional.exists() {
        return conventional;
    }
    std::env::var_os(RUNTIME_ENV).map_or_else(PathBuf::new, PathBuf::from)
}

pub(super) fn cli_environment(command: &mut Command, runtime: &Path) {
    command.env(RUNTIME_ENV, runtime);
}

pub(super) fn managed_pid(_ctx: &Context) -> Option<u32> {
    let p = systemctl_value(
        &["show", "-p", "MainPID", "--value", UNIT],
        COMMAND_TIMEOUT,
        &[0],
    )?;
    p.parse::<u32>().ok().filter(|pid| *pid > 0)
}

pub(super) fn holder_matches(ctx: &Context) -> bool {
    if !unit_ownership(ctx).is_ok_and(|ownership| ownership == "owned")
        || !matches!(
            systemctl_value(&["is-active", UNIT], COMMAND_TIMEOUT, &[0, 3]).as_deref(),
            Some("active" | "activating")
        )
    {
        return false;
    }
    let Some(ancestor) = managed_pid(ctx) else {
        return false;
    };
    let Ok(lock) = fs::symlink_metadata(&ctx.lock_path) else {
        return false;
    };
    let Ok(locks) = fs::read_to_string("/proc/locks") else {
        return false;
    };
    // /proc/locks identifies files by filesystem major, minor and inode.
    let wanted = (libc::major(lock.dev()), libc::minor(lock.dev()), lock.ino());
    locks.lines().any(|line| {
        let fields: Vec<_> = line.split_whitespace().take(6).collect();
        let [_, "FLOCK", _, _, pid, address] = fields.as_slice() else {
            return false;
        };
        let mut parts = address.split(':');
        let id = (
            parts
                .next()
                .and_then(|value| u32::from_str_radix(value, 16).ok()),
            parts
                .next()
                .and_then(|value| u32::from_str_radix(value, 16).ok()),
            parts.next().and_then(|value| value.parse::<u64>().ok()),
        );
        id == (Some(wanted.0), Some(wanted.1), Some(wanted.2))
            && pid
                .parse::<u32>()
                .is_ok_and(|pid| pid_related(pid, ancestor))
    })
}

pub(super) fn stop(ctx: &Context, budget: Duration) -> Result<()> {
    require_owned(ctx)?;
    let output = systemctl(&["stop", UNIT], CONTROL_TIMEOUT)
        .map_err(|error| blocked(format!("systemctl --user stop {UNIT} failed: {error}")))?;
    if !output.status.success() {
        let detail = short_output(if output.stderr.is_empty() {
            &output.stdout
        } else {
            &output.stderr
        });
        return Err(blocked(format!(
            "systemctl --user stop {UNIT} exited {}: {detail}",
            output.status
        )));
    }
    let end = Instant::now() + budget;
    loop {
        let active = systemctl_value(&["is-active", UNIT], COMMAND_TIMEOUT, &[0, 3]);
        let lock = lock_state(&ctx.lock_path);
        if lock == "free" && matches!(active.as_deref(), Some("inactive" | "failed")) {
            return Ok(());
        }
        if Instant::now() >= end {
            return Err(blocked(format!(
                "the service was not confirmed stopped within {}s (is-active: {}; instance lock: {lock})",
                budget.as_secs(),
                active.as_deref().unwrap_or("unknown")
            )));
        }
        thread::sleep(STOP_POLL);
    }
}

pub(super) fn make_runtime(_opid: &str, restore: bool) -> Result<PathBuf> {
    let prefix = if restore { "nx-rest-" } else { "nx-v-" };
    let dir = tempfile::Builder::new().prefix(prefix).tempdir()?.keep();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    Ok(dir)
}

pub(super) struct Process(Child);

impl Process {
    pub(super) fn pid(&self) -> u32 {
        self.0.id()
    }

    pub(super) fn exited(&mut self) -> bool {
        self.0.try_wait().is_ok_and(|status| status.is_some())
    }

    pub(super) fn stop(&mut self, lock: &Path) -> verify::StopEvidence {
        self.stop_with_budgets(lock, Duration::from_secs(15), Duration::from_secs(5))
    }

    fn stop_with_budgets(
        &mut self,
        lock: &Path,
        term_budget: Duration,
        kill_budget: Duration,
    ) -> verify::StopEvidence {
        fn wait(process: &mut Process, lock: &Path, timeout: Duration) -> bool {
            let end = Instant::now() + timeout;
            loop {
                if process.exited() && matches!(probe_lock(lock), Ok(false)) {
                    return true;
                }
                if Instant::now() >= end {
                    return false;
                }
                thread::sleep(Duration::from_millis(100));
            }
        }

        if !self.exited() {
            // SAFETY: a live or unreaped child cannot have its PID reused.
            unsafe { libc::kill(self.pid() as libc::pid_t, libc::SIGTERM) };
        }
        let confirmed = wait(self, lock, term_budget) || {
            if !self.exited() {
                let _ = self.0.kill();
            }
            wait(self, lock, kill_budget)
        };
        let exited = if self.exited() { "yes" } else { "no" };
        let state = lock_state(lock);
        let confirmed = confirmed && state == "free";
        verify::StopEvidence {
            confirmed,
            // Linux has historically accepted a definite process exit and
            // released lock even when shutdown returned a failure code.
            exit_ok: confirmed,
            detail: (!confirmed).then(|| format!(
                "the verification daemon did not stop cleanly (process exited: {exited}; instance lock: {state})"
            )),
        }
    }
}

pub(super) fn launch(program: &Path, home: &Path, runtime: &Path) -> Result<Process> {
    let mut command = Command::new(executable(program, "nexcabd"));
    command
        .args([OsStr::new("--home"), home.as_os_str()])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    cli_environment(&mut command, runtime);
    command.spawn().map(Process).map_err(Error::from)
}

fn pid_related(pid: u32, ancestor: u32) -> bool {
    let mut current = pid;
    for _ in 0..64 {
        if current == 0 {
            break;
        }
        if current == ancestor {
            return true;
        }
        let Some(parent) = fs::read_to_string(format!("/proc/{current}/stat"))
            .ok()
            .and_then(|stat| {
                let (_, tail) = stat.rsplit_once(')')?;
                tail.split_whitespace().nth(1)?.parse::<u32>().ok()
            })
        else {
            break;
        };
        current = parent;
    }
    false
}

fn listener_address(address: &str) -> Option<IpAddr> {
    if address.len() == 8 {
        let word = u32::from_str_radix(address, 16).ok()?;
        return Some(Ipv4Addr::from(word.to_ne_bytes()).into());
    }
    if address.len() != 32 || !address.is_ascii() {
        return None;
    }
    let mut bytes = [0; 16];
    for (index, part) in bytes.as_chunks_mut::<4>().0.iter_mut().enumerate() {
        let word = u32::from_str_radix(&address[index * 8..index * 8 + 8], 16).ok()?;
        part.copy_from_slice(&word.to_ne_bytes());
    }
    Some(Ipv6Addr::from(bytes).into())
}

pub(super) fn listener_matches(address: SocketAddr, pid: u32) -> bool {
    let deadline = Instant::now() + Duration::from_secs(15);
    let mut sockets = BTreeSet::new();
    for table in ["/proc/net/tcp", "/proc/net/tcp6"] {
        let Ok(table) = fs::read_to_string(table) else {
            continue;
        };
        for row in table.lines().skip(1) {
            let fields: Vec<_> = row.split_whitespace().take(10).collect();
            let [_, local, _, "0A", _, _, _, _, _, inode] = fields.as_slice() else {
                continue;
            };
            let Some((hex_address, hex_port)) = local.split_once(':') else {
                continue;
            };
            let bound = listener_address(hex_address).map(|ip| ip.to_canonical());
            if u16::from_str_radix(hex_port, 16) == Ok(address.port())
                && (bound == Some(address.ip().to_canonical())
                    || (address.ip().is_unspecified()
                        && bound == Some(verify::probe_address(address).ip())))
            {
                sockets.insert(format!("socket:[{inode}]"));
            }
        }
    }
    if sockets.is_empty() {
        return false;
    }
    let Ok(processes) = fs::read_dir("/proc") else {
        return false;
    };
    for process in processes.flatten() {
        if Instant::now() >= deadline {
            break;
        }
        let Ok(found) = process.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        if !pid_related(found, pid) {
            continue;
        }
        let Ok(descriptors) = fs::read_dir(process.path().join("fd")) else {
            continue;
        };
        for descriptor in descriptors.flatten() {
            if Instant::now() >= deadline {
                return false;
            }
            if fs::read_link(descriptor.path())
                .ok()
                .is_some_and(|link| sockets.contains(link.as_os_str().to_string_lossy().as_ref()))
            {
                return true;
            }
        }
    }
    false
}

fn process_matches(pid: u32, ctx: &Context, runtime: &Path) -> bool {
    let cmdline = fs::read(format!("/proc/{pid}/cmdline"));
    let environ = fs::read(format!("/proc/{pid}/environ"));
    let (Ok(cmdline), Ok(environ)) = (cmdline, environ) else {
        return false;
    };
    let mut argv = cmdline
        .split(|byte| *byte == 0)
        .filter(|arg| !arg.is_empty());
    if argv.next()
        != Some(
            executable(&ctx.program_dir, "nexcabd")
                .as_os_str()
                .as_bytes(),
        )
    {
        return false;
    }
    let home = argv
        .by_ref()
        .find(|arg| *arg == b"--home")
        .and_then(|_| argv.next());
    let mut expected = b"XDG_RUNTIME_DIR=".to_vec();
    expected.extend(runtime.as_os_str().as_bytes());
    home == Some(ctx.home.as_os_str().as_bytes())
        && !runtime.as_os_str().is_empty()
        && environ
            .split(|byte| *byte == 0)
            .any(|field| field == expected)
}

fn stop_leftover(ctx: &Context, pid: u32, runtime: &Path) -> Option<&'static str> {
    // Hold an OS process reference across attribution and signaling so PID
    // reuse cannot turn an old ledger's PID into a signal to another process.
    let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::pid_t, 0u32) };
    if fd < 0 {
        return if io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
            None
        } else {
            Some("the recorded verification process could not be pinned; its stop is not confirmed")
        };
    }
    // SAFETY: successful pidfd_open yields a new owned file descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
    let exited = || {
        let mut poll = libc::pollfd {
            fd: fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: poll references the initialized pollfd for this call.
        (unsafe { libc::poll(&mut poll, 1, 0) }) == 1 && poll.revents & libc::POLLIN != 0
    };
    if exited() {
        return None;
    }
    if !process_matches(pid, ctx, runtime) {
        return Some(
            "a process with the recorded verification pid is running but cannot be attributed to this operation; it was not stopped",
        );
    }
    for (signal, budget) in [(libc::SIGTERM, 15), (libc::SIGKILL, 5)] {
        if !exited() && process_matches(pid, ctx, runtime) {
            // SAFETY: fd remains a live process descriptor, with no siginfo.
            unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    fd.as_raw_fd(),
                    signal,
                    std::ptr::null::<libc::siginfo_t>(),
                    0u32,
                );
            }
        }
        let end = Instant::now() + Duration::from_secs(budget);
        while Instant::now() < end {
            if exited() && matches!(probe_lock(&ctx.lock_path), Ok(false)) {
                return Some("this operation's leftover verification daemon is confirmed stopped");
            }
            thread::sleep(Duration::from_millis(100));
        }
    }
    Some(
        "this operation's leftover verification daemon stop is not confirmed; it may still be running",
    )
}

pub(super) fn stop_for_manual(ctx: &Context, ledger: &Value) -> String {
    let artifacts = &ledger["artifacts"];
    let mut notes = Vec::<String>::new();
    if let Some(pid) = artifacts["verify_pid"]
        .as_u64()
        .and_then(|pid| u32::try_from(pid).ok())
        .filter(|pid| *pid > 0)
    {
        let runtime = artifacts["verify_runtime"].as_str().unwrap_or_default();
        if let Some(note) = stop_leftover(ctx, pid, Path::new(runtime)) {
            notes.push(note.to_owned());
        }
    }
    if inspect(ctx).is_ok_and(|state| {
        managed(&state) && matches!(state["active"].as_str(), Some("active" | "activating"))
    }) {
        notes.push(match super::stop(ctx) {
            Ok(()) => "the owned managed service is confirmed stopped".to_owned(),
            Err(error) => format!(
                "the owned managed service stop is not confirmed ({error}); it may still be running"
            ),
        });
    }
    notes.push(stop_note(ctx));
    notes.join("; ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_interoperates_with_daemon_lock_and_leaves_missing_file_absent() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("nexcab.lock");
        assert!(!probe_lock(&path).unwrap());
        assert!(!path.exists());
        let lock = nexcab_platform::paths::InstanceLock::acquire(&path).unwrap();
        assert!(probe_lock(&path).unwrap());
        drop(lock);
        assert!(!probe_lock(&path).unwrap());
        assert!(path.exists());
        fs::hard_link(&path, root.path().join("alias")).unwrap();
        assert!(probe_lock(&path).is_err());
    }

    #[test]
    fn proc_listener_addresses_preserve_numeric_addresses() {
        let loopback_v4 = format!("{:08X}", u32::from_ne_bytes([127, 0, 0, 1]));
        let loopback_v6 = format!(
            "000000000000000000000000{:08X}",
            u32::from_ne_bytes([0, 0, 0, 1])
        );
        assert_eq!(
            listener_address(&loopback_v4),
            Some(Ipv4Addr::LOCALHOST.into())
        );
        assert_eq!(
            listener_address(&loopback_v6),
            Some(Ipv6Addr::LOCALHOST.into())
        );
        assert!(listener_address("xxx").is_none());
    }

    #[test]
    fn transient_stop_requires_process_exit_and_released_lock() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("nexcab.lock");
        let mut child = Command::new("/bin/sh")
            .args(["-c", "trap '' TERM; printf ready; exec sleep 30"])
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut ready = [0; 5];
        child.stdout.take().unwrap().read_exact(&mut ready).unwrap();
        assert_eq!(&ready, b"ready");
        let mut process = Process(child);
        assert!(!process.exited());
        let stopped =
            process.stop_with_budgets(&path, Duration::from_millis(100), Duration::from_secs(1));
        assert!(stopped.confirmed, "{:?}", stopped.detail);
        assert!(process.exited());

        let foreign = nexcab_platform::paths::InstanceLock::acquire(&path).unwrap();
        let mut process = Process(Command::new("sleep").arg("30").spawn().unwrap());
        let stopped =
            process.stop_with_budgets(&path, Duration::from_millis(100), Duration::from_secs(1));
        assert!(!stopped.confirmed);
        assert!(process.exited());
        let detail = stopped.detail.unwrap();
        assert!(detail.contains("process exited: yes"), "{detail}");
        assert!(detail.contains("instance lock: held"), "{detail}");
        drop(foreign);
    }

    #[test]
    fn listener_evidence_scopes_port_to_address_and_owning_pid() {
        let listener = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let address = listener.local_addr().unwrap();
        let pid = std::process::id();
        assert!(listener_matches(address, pid));
        assert!(!listener_matches(address, i32::MAX as u32));
        let other = SocketAddr::from(([127, 0, 0, 2], address.port()));
        assert!(!listener_matches(other, pid));
    }

    #[test]
    fn systemd_unit_requires_installer_marker_and_exact_arguments() {
        let root = tempfile::tempdir().unwrap();
        let mut ctx = Context {
            home: root.path().join("home"),
            program_dir: root.path().join("program"),
            unit_path: root.path().join(UNIT),
            ..Context::default()
        };
        assert_eq!(unit_ownership(&ctx).unwrap(), "absent");
        let content = format!(
            "# Managed by the nexcab installer\nExecStart=\"{}\" --home \"{}\"\n",
            executable(&ctx.program_dir, "nexcabd").display(),
            ctx.home.display()
        );
        fs::write(&ctx.unit_path, content).unwrap();
        assert_eq!(unit_ownership(&ctx).unwrap(), "owned");
        let alias = root.path().join("alias");
        std::os::unix::fs::symlink(&ctx.unit_path, &alias).unwrap();
        ctx.unit_path = alias;
        assert_eq!(unit_ownership(&ctx).unwrap(), "symlink");
    }
}
