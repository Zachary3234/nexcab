//! Test-only barriers, triggers and fault injection hooks for daemon lifecycle tests.

use std::fs;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct Hooks {
    pub trigger: Option<PathBuf>,
    #[cfg(unix)]
    pub stage: Option<PathBuf>,
    pub barrier_stage: Option<String>,
    pub barrier_dir: Option<PathBuf>,
    pub fault: Option<String>,
    #[cfg(windows)]
    pub pending_evidence: Option<PathBuf>,
}

static HOOKS: OnceLock<Hooks> = OnceLock::new();

pub fn set_hooks(hooks: Hooks) {
    let _ = HOOKS.set(hooks);
}

fn hooks() -> Option<&'static Hooks> {
    HOOKS.get()
}

pub fn trigger_path() -> Option<PathBuf> {
    hooks().and_then(|hooks| hooks.trigger.clone())
}

#[cfg(unix)]
pub fn mark_admin_read_stage() {
    if let Some(path) = hooks().and_then(|hooks| hooks.stage.as_ref())
        && !path.exists()
    {
        let _ = fs::write(path, b"admin_read_entered");
    }
}

#[cfg(windows)]
pub(crate) fn pending_observer() -> Option<nexcab_platform::PendingObserver> {
    let path = hooks().and_then(|hooks| hooks.pending_evidence.clone())?;
    Some(std::sync::Arc::new(move |event| {
        let line = match event {
            nexcab_platform::PendingEvent::Issued {
                id,
                kind,
                requested,
            } => {
                format!(
                    "pending id={id} kind={} requested={requested}",
                    kind.as_str()
                )
            }
            nexcab_platform::PendingEvent::Confirmed {
                id,
                kind,
                final_code,
                transferred,
            } => format!(
                "confirmed id={id} kind={} final_code={final_code} transferred={transferred}",
                kind.as_str()
            ),
            nexcab_platform::PendingEvent::Released { id, kind } => {
                format!("released id={id} kind={}", kind.as_str())
            }
        };
        if let Ok(mut file) = fs::OpenOptions::new().create(true).append(true).open(&path) {
            use std::io::Write;
            let _ = writeln!(file, "{line}");
            let _ = file.flush();
        }
    }))
}

pub fn fault_enabled(name: &str) -> bool {
    hooks()
        .and_then(|hooks| hooks.fault.as_deref())
        .is_some_and(|fault| fault.split(',').any(|item| item.trim() == name))
}

/// Deterministic delay injection for timeline overrun diagnostics.
pub fn inject_delay(name: &str) {
    if !fault_enabled(name) {
        return;
    }
    let millis = match name {
        "join_delay" => 170,
        "release_delay" => 240,
        "probe_stop_delay" => 350,
        "storage_close_delay" => 350,
        "storage_close_timeout" => 3_500,
        _ => 0,
    };
    if millis > 0 {
        std::thread::sleep(Duration::from_millis(millis));
    }
}

/// Test barrier: creates `<stage>.ready` and waits for `<stage>.release`.
pub fn barrier(stage: &str) {
    let Some(hooks) = hooks() else {
        return;
    };
    if hooks.barrier_stage.as_deref() != Some(stage) {
        return;
    }
    let Some(dir) = hooks.barrier_dir.as_ref() else {
        return;
    };
    let _ = fs::create_dir_all(dir);
    let ready = dir.join(format!("{stage}.ready"));
    let release = dir.join(format!("{stage}.release"));
    let _ = fs::write(&ready, b"ready");
    let deadline = Instant::now() + Duration::from_secs(30);
    while !release.exists() {
        if Instant::now() >= deadline {
            break;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
}
