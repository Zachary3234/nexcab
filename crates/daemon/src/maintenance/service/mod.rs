//! Runtime evidence and platform operations for offline maintenance.

use std::{
    ffi::OsStr,
    fs::File,
    io::{Read, Seek},
    net::{IpAddr, SocketAddr, TcpStream},
    process::{Command, Output, Stdio},
    thread,
    time::{Duration, Instant},
};

use super::*;

#[cfg(all(test, target_os = "linux"))]
pub(super) mod fixture;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as platform;
mod verify;
pub(super) use verify::{verify, verify_restored};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
use windows as platform;
#[cfg(windows)]
mod windows_path;
#[cfg(windows)]
pub(super) use windows_path::{
    canonical_windows, check_ancestors, rename_windows, root_id, space_windows, windows_mode,
};

const READY_TIMEOUT: Duration = Duration::from_secs(30);
const STOP_TIMEOUT: Duration = Duration::from_secs(30);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(50);
const LOCK_FILE: &str = ".upgrade-lock";
const DEFAULT_GATEWAY: &str = "127.0.0.1:5080";

fn run(mut command: Command, timeout: Duration) -> io::Result<Output> {
    const LIMIT: u64 = 1024 * 1024;
    // Separate temporary captures avoid pipe backpressure and waits on
    // inherited output handles when a command times out.
    let mut stdout = tempfile::tempfile()?;
    let mut stderr = tempfile::tempfile()?;
    command
        .stdin(Stdio::null())
        .stdout(stdout.try_clone()?)
        .stderr(stderr.try_clone()?);
    let mut child = command.spawn()?;
    let deadline = Instant::now() + timeout;
    loop {
        if [&stdout, &stderr]
            .iter()
            .any(|file| file.metadata().is_ok_and(|info| info.len() > LIMIT))
        {
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::other("command output limit exceeded"));
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                fn capture(file: &mut File) -> io::Result<Vec<u8>> {
                    file.rewind()?;
                    let mut bytes = Vec::new();
                    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
                    if bytes.len() as u64 > LIMIT {
                        return Err(io::Error::other("command output limit exceeded"));
                    }
                    Ok(bytes)
                }
                return Ok(Output {
                    status,
                    stdout: capture(&mut stdout)?,
                    stderr: capture(&mut stderr)?,
                });
            }
            Ok(None) if Instant::now() < deadline => thread::sleep(POLL),
            replay => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(replay.err().unwrap_or_else(|| {
                    io::Error::new(io::ErrorKind::TimedOut, "command timed out")
                }));
            }
        }
    }
}

fn executable(program: &Path, name: &str) -> PathBuf {
    program
        .join("bin")
        .join(format!("{name}{}", std::env::consts::EXE_SUFFIX))
}

fn short_output(output: &[u8]) -> String {
    String::from_utf8_lossy(output)
        .trim()
        .chars()
        .take(200)
        .collect()
}

pub(super) fn acquire_prefix(ctx: &Context) -> Result<File> {
    ensure_private(&ctx.state_dir)?;
    let path = ctx.state_dir.join(LOCK_FILE);
    acquire_lock(&path, true).map_err(|failure| match failure {
        LockFailure::Busy => rejected(format!(
            "another upgrade, restore or installer operation is in progress for this prefix (lock {}); concurrent operations are rejected",
            path.display()
        )),
        failure => lock_error(&path, failure),
    })
}

pub(super) fn acquire_instance(ctx: &Context) -> Result<File> {
    acquire_lock(&ctx.lock_path, false).map_err(|failure| match failure {
        LockFailure::Busy => blocked(format!(
            "the home instance lock ({}) is held by another writer; refusing to proceed, no changes were made",
            ctx.lock_path.display()
        )),
        failure => lock_error(&ctx.lock_path, failure),
    })
}

#[derive(Debug)]
enum LockFailure {
    Busy,
    Open(io::Error),
    #[cfg(target_os = "linux")]
    Lock(io::Error),
}

fn lock_error(path: &Path, failure: LockFailure) -> Error {
    match failure {
        LockFailure::Busy => blocked(format!("lock busy: {}", path.display())),
        LockFailure::Open(error) => {
            rejected(format!("cannot open lock {}: {error}", path.display()))
        }
        #[cfg(target_os = "linux")]
        LockFailure::Lock(error) => {
            blocked(format!("cannot acquire lock {}: {error}", path.display()))
        }
    }
}

fn acquire_lock(path: &Path, prefix: bool) -> std::result::Result<File, LockFailure> {
    #[cfg(windows)]
    return platform::open_lock(path, prefix, prefix);
    #[cfg(target_os = "linux")]
    {
        let _ = prefix;
        platform::open_lock(path, true)
    }
}

pub(super) fn probe_lock(path: &Path) -> Result<bool> {
    if path.as_os_str().is_empty() {
        return Err(blocked("the instance lock path is unknown"));
    }
    #[cfg(windows)]
    let probe = platform::open_lock(path, false, false);
    #[cfg(target_os = "linux")]
    let probe = platform::open_lock(path, false);
    match probe {
        Ok(_) => Ok(false),
        Err(LockFailure::Busy) => Ok(true),
        #[cfg(target_os = "linux")]
        Err(LockFailure::Open(error)) if error.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(failure) => Err(blocked(format!(
            "the instance lock cannot be verified: {}",
            lock_error(path, failure)
        ))),
    }
}

fn lock_state(path: &Path) -> &'static str {
    match probe_lock(path) {
        Ok(false) => "free",
        Ok(true) => "held",
        Err(_) => "unavailable",
    }
}

pub(super) fn wait_released(lock: &Path) -> bool {
    let end = Instant::now() + Duration::from_secs(15);
    loop {
        match probe_lock(lock) {
            Ok(false) => return true,
            Ok(true) if Instant::now() < end => thread::sleep(POLL),
            _ => return false,
        }
    }
}

fn gateway_address(config: &Value) -> Result<SocketAddr> {
    let raw = match config["daemon"].get("gateway") {
        Some(value) => value
            .as_str()
            .ok_or_else(|| rejected("daemon.gateway must be a numeric IP:port string"))?,
        None => DEFAULT_GATEWAY,
    };
    raw.trim()
        .parse()
        .map_err(|_| rejected(format!("invalid daemon.gateway: {raw}")))
}

pub(super) fn check_gateway(config: &Value) -> Result<()> {
    gateway_address(config).map(|_| ())
}

pub(super) fn gateway_free(config: &Value) -> Result<bool> {
    let gateway = gateway_address(config)?;
    if gateway.port() == 0 {
        return Ok(true);
    }
    port_free(&gateway.ip().to_string(), &gateway.port().to_string())
        .map_err(|error| rejected(format!("port probe failed: {error}")))
}

pub(super) fn inspect(ctx: &Context) -> Result<Value> {
    platform::inspect(ctx)
}

pub(super) fn managed(service: &Value) -> bool {
    if cfg!(windows) {
        service["ownership"] == "owned"
    } else {
        service["managed_by_systemd"] == true
    }
}

pub(super) fn holder_matches(ctx: &Context, service: &Value) -> bool {
    managed(service)
        && (service["active"] == "active"
            || (cfg!(target_os = "linux") && service["active"] == "activating"))
        && platform::holder_matches(ctx)
}

/// Attribute live WAL companions to the same managed instance on both
/// sides of the snapshot. Never use this path for a backup or cutover.
pub(super) fn managed_database(
    ctx: &Context,
    info: &Value,
    include_digest: bool,
    observe: impl FnOnce(&database::ManagedEvidence) -> Result<()>,
) -> Result<database::ManagedEvidence> {
    let owner = || -> Result<u32> {
        let service = inspect(ctx)?;
        let pid = platform::managed_pid(ctx).filter(|_| service["active"] == "active");
        if !probe_lock(&ctx.lock_path)? || !holder_matches(ctx, &service) {
            return Err(blocked(
                "database lock cannot be attributed to the managed service",
            ));
        }
        pid.ok_or_else(|| blocked("the managed service has no confirmed pid"))
    };
    let private = |path: &Path| -> Result<()> {
        if !plain_file(path) || canonical(path)? != path || private_mode(path)? != "0600" {
            return Err(blocked(
                "missing or unsafe managed database or companion file",
            ));
        }
        Ok(())
    };
    let files = || -> Result<()> {
        private(&ctx.db_path)?;
        for (suffix, path) in backup::sidecar_paths(&ctx.db_path) {
            if suffix == "-journal" {
                if exists(&path) {
                    return Err(blocked("managed database has a rollback journal"));
                }
            } else {
                private(&path)?;
            }
        }
        Ok(())
    };
    let pid = owner()?;
    files()?;
    database::managed(&ctx.db_path, info, include_digest, |evidence| {
        files()?;
        #[cfg(all(test, target_os = "linux"))]
        super::fixture::point("managed-wal-owner-recheck");
        if owner()? != pid {
            return Err(blocked(
                "managed service changed during database inspection",
            ));
        }
        observe(evidence)
    })
}

pub(super) fn stop(ctx: &Context) -> Result<()> {
    platform::stop(ctx, STOP_TIMEOUT)
}

pub(super) fn stop_note(ctx: &Context) -> String {
    let lock = lock_state(&ctx.lock_path);
    let active = inspect(ctx)
        .ok()
        .filter(managed)
        .and_then(|value| value["active"].as_str().map(str::to_owned));
    match (lock, active.as_deref()) {
        ("held", _) | (_, Some("active" | "activating" | "deactivating" | "reloading")) => {
            "the service remains running and its stop is not confirmed"
        }
        ("free", Some("inactive" | "failed")) => {
            "the service is confirmed stopped (instance lock free and unit inactive)"
        }
        _ => "the service stop is not confirmed",
    }
    .to_owned()
}

pub(super) fn stop_for_manual(ctx: &Context, ledger: &Value) -> String {
    platform::stop_for_manual(ctx, ledger)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gateway_accepts_numeric_addresses_and_uses_the_default() {
        assert_eq!(
            gateway_address(&json!({})).unwrap().to_string(),
            DEFAULT_GATEWAY
        );
        assert!(check_gateway(&json!({"daemon":{"gateway":" [::1]:0 "}})).is_ok());
        assert!(check_gateway(&json!({"daemon":{"gateway":"localhost:1"}})).is_err());
        assert!(check_gateway(&json!({"daemon":{"gateway":123}})).is_err());
        let any_v4 = gateway_address(&json!({"daemon":{"gateway":"0.0.0.0:5099"}})).unwrap();
        let any_v6 = gateway_address(&json!({"daemon":{"gateway":"[::]:5099"}})).unwrap();
        assert!(any_v4.ip().is_unspecified());
        assert!(any_v6.ip().is_unspecified());
        assert_eq!(verify::probe_ip(any_v4.ip()).to_string(), "127.0.0.1");
        assert_eq!(verify::probe_ip(any_v6.ip()).to_string(), "::1");
    }
}
