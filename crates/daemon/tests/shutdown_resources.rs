//! Linux file-descriptor release test for repeated daemon initialize/shutdown cycles.

#![cfg(target_os = "linux")]

use nexcab_daemon::runtime::DaemonRuntime;

fn open_fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("read /proc/self/fd")
        .count()
}

#[test]
fn repeated_initialize_and_shutdown_releases_descriptors() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home_path = temp.path().join("home");

    {
        let mut warmup = DaemonRuntime::initialize(Some(&home_path)).expect("warmup initialize");
        let _ = warmup.node_id();
        warmup.shutdown().expect("warmup shutdown");
    }
    let baseline = open_fd_count();

    for _ in 0..25 {
        let mut runtime = DaemonRuntime::initialize(Some(&home_path)).expect("initialize runtime");
        assert_eq!(runtime.node_id().len(), 64);
        assert_eq!(runtime.schema_version(), 1);
        runtime.shutdown().expect("shutdown runtime");
        assert!(runtime.is_shutdown());
    }

    let after = open_fd_count();
    assert!(
        after <= baseline,
        "descriptor count grew from {baseline} to {after} after shutdown cycles"
    );
}
