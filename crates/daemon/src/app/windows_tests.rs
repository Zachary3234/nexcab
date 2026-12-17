use std::path::PathBuf;
use std::process::ExitCode;

use crate::app::run_daemon;
use crate::app::test_hooks;

#[test]
fn child_driver() {
    let Ok(home) = std::env::var("CAB008_WINSTOP_CHILD_HOME") else {
        return;
    };
    let trigger = std::env::var_os("CAB008_WINSTOP_TRIGGER").map(PathBuf::from);
    let barrier_stage = std::env::var("CAB008_WINSTOP_BARRIER_STAGE").ok();
    let barrier_dir = std::env::var_os("CAB008_WINSTOP_BARRIER_DIR").map(PathBuf::from);
    let fault = std::env::var("CAB008_WINSTOP_FAULT").ok();
    let pending_evidence = std::env::var_os("CAB008_WINSTOP_PENDING_EVIDENCE").map(PathBuf::from);
    test_hooks::set_hooks(test_hooks::Hooks {
        trigger,
        barrier_stage,
        barrier_dir,
        fault,
        pending_evidence,
    });
    let code = run_daemon(Some(PathBuf::from(home)));
    let success = code == ExitCode::SUCCESS;
    std::process::exit(if success { 0 } else { 1 });
}
