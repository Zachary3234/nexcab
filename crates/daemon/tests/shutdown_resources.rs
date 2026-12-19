//! Linux file-descriptor release test for repeated daemon initialize/shutdown cycles.

#![cfg(target_os = "linux")]

use nexcab_daemon::runtime::DaemonRuntime;
use nexcab_protocol::node_message::DirectoryUpdate;
use rusqlite::Connection;

fn open_fd_count() -> usize {
    std::fs::read_dir("/proc/self/fd")
        .expect("read /proc/self/fd")
        .count()
}

/// Writes an isolated new-schema config so the test never binds the default
/// fixed node port.
fn write_isolated_daemon_config(home: &std::path::Path) {
    std::fs::create_dir_all(home).expect("create home");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(home, std::fs::Permissions::from_mode(0o700)).expect("home perms");
    }
    let path = home.join("config.toml");
    std::fs::write(
        &path,
        "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\ngateway = \"127.0.0.1:0\"\n",
    )
    .expect("write config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600))
            .expect("config perms");
    }
}

#[test]
fn repeated_initialize_and_shutdown_releases_descriptors() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home_path = temp.path().join("home");
    write_isolated_daemon_config(&home_path);

    {
        let mut warmup = DaemonRuntime::initialize(Some(&home_path)).expect("warmup initialize");
        let _ = warmup.node_id();
        warmup.shutdown().expect("warmup shutdown");
    }
    let baseline = open_fd_count();

    for _ in 0..25 {
        let mut runtime = DaemonRuntime::initialize(Some(&home_path)).expect("initialize runtime");
        assert_eq!(runtime.node_id().len(), 64);
        assert_eq!(runtime.schema_version(), 5);
        runtime.shutdown().expect("shutdown runtime");
        assert!(runtime.is_shutdown());
    }

    let after = open_fd_count();
    assert!(
        after <= baseline,
        "descriptor count grew from {baseline} to {after} after shutdown cycles"
    );

    // Repeated failed initialization on an incompatible database must release
    // all handles and leave the database untouched.
    let fail_home = temp.path().join("fail-home");
    write_isolated_daemon_config(&fail_home);
    let node_id = {
        let mut runtime =
            DaemonRuntime::initialize(Some(&fail_home)).expect("initialize failing home");
        let node_id = runtime.node_id().to_owned();
        runtime.shutdown().expect("shutdown failing home");
        node_id
    };
    let database_path = fail_home.join("data").join("nexcab.sqlite");
    {
        let connection = Connection::open(&database_path).expect("open database to corrupt");
        connection
            .execute_batch(
                "PRAGMA foreign_keys = ON;
                 DROP TABLE directory_snapshots;
                 CREATE TABLE directory_snapshots (x TEXT);
                 INSERT INTO directory_snapshots (x) VALUES ('keep');
                 PRAGMA user_version = 1;",
            )
            .expect("install incompatible schema");
    }
    let fail_baseline = open_fd_count();
    for attempt in 0..25 {
        let result = DaemonRuntime::initialize(Some(&fail_home));
        assert!(
            result.is_err(),
            "attempt {attempt}: incompatible database must not initialize"
        );
    }
    let fail_after = open_fd_count();
    assert!(
        fail_after <= fail_baseline,
        "descriptor count grew from {fail_baseline} to {fail_after} after failed startups"
    );
    {
        let connection = Connection::open(&database_path).expect("open database after failures");
        let version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .expect("read user_version");
        assert_eq!(version, 1);
        let kept: String = connection
            .query_row("SELECT x FROM directory_snapshots", [], |row| row.get(0))
            .expect("read preserved row");
        assert_eq!(kept, "keep");
    }

    // Repair the fixture and verify identity stability and restored read/write.
    {
        let connection = Connection::open(&database_path).expect("open database to repair");
        connection
            .execute_batch(
                "PRAGMA foreign_keys = ON;
                 DROP TABLE directory_snapshots;
                 DROP TABLE IF EXISTS peers;
                 DROP TABLE IF EXISTS relations;
                 DROP TABLE IF EXISTS invites;
                 DROP TABLE IF EXISTS enrollment_operations;
                 DROP TABLE IF EXISTS grant_tombstones;
                 DROP TABLE IF EXISTS local_directory_publications;
                 DROP TABLE IF EXISTS remote_directory_watermarks;
                 DROP TABLE IF EXISTS remote_directory_projections;
                 DROP TABLE IF EXISTS peer_dial_addresses;
                 DROP TABLE IF EXISTS tcp_mappings;
                 CREATE TABLE directory_snapshots (
                     node_id TEXT PRIMARY KEY NOT NULL,
                     node_name TEXT NOT NULL,
                     version INTEGER NOT NULL,
                     snapshot BLOB NOT NULL
                 );
                 PRAGMA user_version = 0;",
            )
            .expect("restore compatible schema");
    }
    let mut recovered =
        DaemonRuntime::initialize(Some(&fail_home)).expect("recover after fixture repair");
    assert_eq!(recovered.node_id(), node_id);
    assert_eq!(recovered.schema_version(), 5);
    let update = DirectoryUpdate {
        node_id: "a".repeat(64),
        node_name: "recovered-node".to_owned(),
        grant_id: None,
        version: 1,
        entries: Vec::new(),
    };
    recovered
        .store_mut()
        .expect("open store after recovery")
        .replace_snapshot(&update)
        .expect("write snapshot after recovery");
    assert_eq!(
        recovered
            .store()
            .expect("open store for read")
            .load_snapshot(&update.node_id)
            .expect("load snapshot after recovery"),
        Some(update)
    );
    recovered.shutdown().expect("shutdown recovered runtime");
    assert!(recovered.is_shutdown());
    assert!(recovered.store().is_err());
    recovered.shutdown().expect("repeat shutdown is a no-op");
}
