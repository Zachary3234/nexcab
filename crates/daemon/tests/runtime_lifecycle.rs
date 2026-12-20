//! Integration tests for daemon startup, restart, and shutdown lifecycle.

use std::path::Path;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use nexcab_daemon::directory_store::StoreError;
use nexcab_daemon::directory_sync::PublishOutcome;
use nexcab_daemon::identity::NODE_KEY_FILE_NAME;
use nexcab_daemon::logging::{Logger, REDACTED_PLACEHOLDER};
use nexcab_daemon::runtime::{DaemonRuntime, INITIAL_CONFIG_CONTENT, RuntimeError};
use nexcab_daemon::storage::StorageError;
use nexcab_protocol::node_frame::NodeFrameDecoder;
use nexcab_protocol::node_message::{DirectoryUpdate, NodeMessage, decode_message};
use rusqlite::Connection;

const SAMPLE_FRAME_HEX: &str =
    include_str!("../../../docs/protocols/samples/directory_update.frame.hex");

fn decode_hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    assert!(digits.len().is_multiple_of(2));
    digits
        .chunks(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16)
                .expect("valid hex digits")
        })
        .collect()
}

fn sample_update() -> DirectoryUpdate {
    let frame = decode_hex(SAMPLE_FRAME_HEX);
    let mut decoder = NodeFrameDecoder::new();
    let mut frames = decoder.feed(&frame).expect("sample frame decodes");
    decoder.finish().expect("sample frame is complete");
    assert_eq!(frames.len(), 1);
    let payload = frames.remove(0);
    let message = decode_message(&payload).expect("sample message decodes");
    let NodeMessage::DirectoryUpdate(update) = message else {
        panic!("sample fixture must be a directory.update message");
    };
    update
}

fn read_log(home_root: &Path) -> String {
    std::fs::read_to_string(home_root.join("logs").join("nexcabd.log")).expect("read log")
}

fn assert_log_has_no_key_material(log: &str, key_pem: &str) {
    assert!(!log.contains("PRIVATE KEY"));
    for line in key_pem.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("-----") {
            continue;
        }
        assert!(!log.contains(trimmed), "log leaked private key body line");
    }
}

/// Writes a new-schema config with isolated ephemeral listeners so parallel
/// tests never contend for the default fixed node and gateway ports.
fn write_isolated_daemon_config(home_path: &Path) {
    std::fs::create_dir_all(home_path).expect("create home");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(home_path, std::fs::Permissions::from_mode(0o700))
            .expect("private home");
    }
    let config_path = home_path.join("config.toml");
    std::fs::write(
        &config_path,
        "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\ngateway = \"127.0.0.1:0\"\n",
    )
    .expect("write isolated daemon config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))
            .expect("private config");
    }
}

#[test]
fn initialize_creates_private_layout_migrated_storage_and_keyless_log() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home_path = temp.path().join("home");
    let mut runtime =
        DaemonRuntime::initialize(Some(&home_path)).expect("initialize daemon runtime");

    let home = runtime.home();
    assert_eq!(home.root(), home_path.as_path());
    assert_eq!(home.config_path(), home_path.join("config.toml"));
    assert_eq!(runtime.schema_version(), 5);
    assert!(home.identity_dir().is_dir());
    assert!(home.services_dir().is_dir());
    assert!(home.data_dir().is_dir());
    assert!(home.logs_dir().is_dir());
    assert!(home.cache_dir().is_dir());
    assert!(home.database_path().is_file());
    assert_eq!(
        std::fs::read_to_string(home.config_path()).expect("read config"),
        INITIAL_CONFIG_CONTENT
    );

    let node_id = runtime.node_id().to_owned();
    assert_eq!(node_id.len(), 64);
    assert!(node_id.bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(runtime.identity().created());

    let key_pem = std::fs::read_to_string(home.identity_dir().join(NODE_KEY_FILE_NAME))
        .expect("read identity key");
    let log = read_log(&home_path);
    assert!(log.contains(&format!("node_id={node_id}")));
    assert!(log.contains("identity created"));
    assert!(log.contains("schema_version=5"));
    assert!(
        log.contains("daemon name: "),
        "fresh template must report the display-only system host name: {log}"
    );
    assert!(
        log.contains("node enrollment listening: 0.0.0.0:5022"),
        "fresh install must bind the default node port on the IPv4 wildcard: {log}"
    );
    assert_log_has_no_key_material(&log, &key_pem);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for directory in [
            home_path.clone(),
            home.identity_dir(),
            home.services_dir(),
            home.data_dir(),
            home.logs_dir(),
            home.cache_dir(),
        ] {
            let mode = std::fs::metadata(&directory)
                .expect("directory metadata")
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o700, "unexpected mode for {}", directory.display());
        }
        let key_mode = std::fs::metadata(home.identity_dir().join(NODE_KEY_FILE_NAME))
            .expect("key metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(key_mode, 0o600);
        let log_mode = std::fs::metadata(home.log_path())
            .expect("log metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(log_mode, 0o600);
    }

    runtime.shutdown().expect("shutdown runtime");
}

#[test]
fn restart_restores_identity_and_directory_state() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home_path = temp.path().join("home");
    write_isolated_daemon_config(&home_path);
    let update = sample_update();

    let node_id = {
        let mut runtime = DaemonRuntime::initialize(Some(&home_path)).expect("first initialize");
        let node_id = runtime.node_id().to_owned();
        runtime
            .store_mut()
            .expect("open store")
            .replace_snapshot(&update)
            .expect("store snapshot");
        runtime.shutdown().expect("shutdown first runtime");
        assert!(runtime.is_shutdown());
        node_id
    };

    let key_path = home_path.join("identity").join(NODE_KEY_FILE_NAME);
    let key_before = std::fs::read(&key_path).expect("read key before restart");

    let mut restarted = DaemonRuntime::initialize(Some(&home_path)).expect("second initialize");
    assert_eq!(restarted.node_id(), node_id);
    assert!(!restarted.identity().created());
    assert_eq!(restarted.schema_version(), 5);
    assert_eq!(
        std::fs::read(&key_path).expect("read key after restart"),
        key_before
    );
    assert_eq!(
        restarted
            .store()
            .expect("open store")
            .load_snapshot(&update.node_id)
            .expect("load snapshot"),
        Some(update)
    );

    let log = read_log(&home_path);
    assert!(log.contains("identity loaded"));
    assert!(log.contains("shutdown: closing storage and log"));
    restarted.shutdown().expect("shutdown restarted runtime");
}

#[test]
fn legacy_config_logs_migration_hint_and_daemon_config_logs_gateway_exposure_warning() {
    let temp = tempfile::tempdir().expect("temp directory");
    let legacy_home = temp.path().join("legacy-home");
    std::fs::create_dir(&legacy_home).expect("create legacy home");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&legacy_home, std::fs::Permissions::from_mode(0o700))
            .expect("private legacy home");
    }
    // Previous placeholder content from earlier releases: must be treated as
    // legacy, never overwritten, and never expanded to wildcard listeners.
    let legacy_placeholder = "# NexCab static runtime configuration.\n# Created on first start. Static parameters are added by later tasks.\n";
    let legacy_config_path = legacy_home.join("config.toml");
    std::fs::write(&legacy_config_path, legacy_placeholder).expect("write legacy placeholder");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&legacy_config_path, std::fs::Permissions::from_mode(0o600))
            .expect("private legacy config");
    }
    {
        let mut runtime =
            DaemonRuntime::initialize(Some(&legacy_home)).expect("initialize legacy runtime");
        runtime.shutdown().expect("shutdown legacy runtime");
    }
    assert_eq!(
        std::fs::read_to_string(&legacy_config_path).expect("read legacy config"),
        legacy_placeholder,
        "legacy placeholder config must never be overwritten"
    );
    let legacy_log = read_log(&legacy_home);
    assert!(
        legacy_log.contains("WARN legacy [gateway]/[node] configuration detected"),
        "legacy config must log the migration hint: {legacy_log}"
    );
    assert!(
        legacy_log.contains("node enrollment listening: 127.0.0.1:"),
        "legacy placeholder must keep the loopback ephemeral node listener: {legacy_log}"
    );
    assert!(
        !legacy_log.contains("node enrollment listening: 0.0.0.0"),
        "legacy placeholder must not expand to wildcard listeners: {legacy_log}"
    );
    assert!(
        !legacy_log.contains("security warning"),
        "loopback gateway must not log the exposure warning: {legacy_log}"
    );

    let daemon_home = temp.path().join("daemon-home");
    std::fs::create_dir(&daemon_home).expect("create daemon home");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&daemon_home, std::fs::Permissions::from_mode(0o700))
            .expect("private home");
    }
    let config_path = daemon_home.join("config.toml");
    std::fs::write(
        &config_path,
        "[daemon]\nport = 0\nlisten = [\"127.0.0.1\"]\ngateway = \"192.168.1.20:5080\"\n",
    )
    .expect("write daemon config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))
            .expect("private config");
    }
    {
        let mut runtime = DaemonRuntime::initialize(Some(&daemon_home))
            .expect("initialize daemon-schema runtime");
        runtime.shutdown().expect("shutdown daemon-schema runtime");
    }
    let daemon_log = read_log(&daemon_home);
    assert!(
        daemon_log.contains(
            "WARN security warning: HTTP gateway listens on non-loopback address 192.168.1.20:5080"
        ),
        "non-loopback gateway must log the exposure warning: {daemon_log}"
    );
    assert!(daemon_log.contains("remote node services"));
    assert!(daemon_log.contains("firewall rules are not changed"));
    assert!(
        !daemon_log.contains("legacy [gateway]/[node] configuration detected"),
        "daemon schema must not log the legacy migration hint: {daemon_log}"
    );
}

#[test]
fn repeated_initialization_preserves_identity_and_custom_config() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home_path = temp.path().join("home");
    write_isolated_daemon_config(&home_path);

    let first_node_id = {
        let mut runtime = DaemonRuntime::initialize(Some(&home_path)).expect("first initialize");
        let node_id = runtime.node_id().to_owned();
        runtime.shutdown().expect("shutdown first runtime");
        node_id
    };

    let custom_config = "# custom configuration\nsetting = 1\n";
    std::fs::write(home_path.join("config.toml"), custom_config).expect("write custom config");

    for _ in 0..2 {
        let mut runtime = DaemonRuntime::initialize(Some(&home_path)).expect("repeated initialize");
        assert_eq!(runtime.node_id(), first_node_id);
        assert!(!runtime.identity().created());
        assert_eq!(
            std::fs::read_to_string(home_path.join("config.toml")).expect("read config"),
            custom_config
        );
        runtime.shutdown().expect("shutdown repeated runtime");
    }
}

#[cfg(unix)]
#[test]
fn initialize_rejects_insecure_home_and_identity_directories() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().expect("temp directory");
    let home_path = temp.path().join("home");
    std::fs::create_dir(&home_path).expect("create home");
    std::fs::set_permissions(&home_path, std::fs::Permissions::from_mode(0o777))
        .expect("widen home permissions");

    let error = DaemonRuntime::initialize(Some(&home_path)).expect_err("insecure home rejected");
    assert!(matches!(error, RuntimeError::Home(_)));
    assert!(!home_path.join("identity").exists());
    assert!(!home_path.join("data").exists());

    std::fs::set_permissions(&home_path, std::fs::Permissions::from_mode(0o700))
        .expect("restore home permissions");
    write_isolated_daemon_config(&home_path);
    let mut runtime = DaemonRuntime::initialize(Some(&home_path)).expect("initialize after fix");
    runtime.shutdown().expect("shutdown runtime");

    std::fs::set_permissions(
        home_path.join("identity"),
        std::fs::Permissions::from_mode(0o755),
    )
    .expect("widen identity directory permissions");
    let error =
        DaemonRuntime::initialize(Some(&home_path)).expect_err("insecure identity dir rejected");
    assert!(matches!(error, RuntimeError::Home(_)));
}

#[test]
fn shutdown_is_idempotent_and_releases_store_access() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home_path = temp.path().join("home");
    write_isolated_daemon_config(&home_path);
    let mut runtime = DaemonRuntime::initialize(Some(&home_path)).expect("initialize runtime");

    assert!(runtime.store().is_ok());
    runtime.shutdown().expect("first shutdown");
    assert!(runtime.is_shutdown());
    runtime.shutdown().expect("second shutdown is a no-op");
    assert!(matches!(runtime.store(), Err(RuntimeError::Shutdown)));
    assert!(matches!(runtime.store_mut(), Err(RuntimeError::Shutdown)));

    let mut restarted =
        DaemonRuntime::initialize(Some(&home_path)).expect("restart after shutdown");
    assert_eq!(restarted.schema_version(), 5);
    restarted.shutdown().expect("shutdown restarted runtime");
}

#[test]
fn logger_redacts_pem_blocks_and_collapses_newlines() {
    let temp = tempfile::tempdir().expect("temp directory");
    let log_path = temp.path().join("nexcabd.log");
    let mut logger = Logger::open(&log_path).expect("open logger");
    let key_pem = "\
-----BEGIN OPENSSH PRIVATE KEY-----
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gtZW
QyNTUxOQAAACCzPq7zfqLffKoBDe/eo04kH2XxtSmk9D7RQyf1xUqrYgAAAJgAIAxdACAM
-----END OPENSSH PRIVATE KEY-----";

    logger
        .info(&format!("accidental key dump:\n{key_pem}\nend"))
        .expect("write redacted record");
    logger
        .warn("single line -----BEGIN OPENSSH PRIVATE KEY----- secret -----END OPENSSH PRIVATE KEY----- tail")
        .expect("write single-line redacted record");
    logger.close().expect("close logger");

    let contents = std::fs::read_to_string(&log_path).expect("read log");
    assert!(contents.contains(REDACTED_PLACEHOLDER));
    assert!(!contents.contains("PRIVATE KEY"));
    assert!(!contents.contains("b3BlbnNzaC1rZXktdjE"));
    assert!(!contents.contains("secret"));
    assert!(contents.contains("accidental key dump:"));
    assert!(contents.contains("tail"));
    for line in contents.lines() {
        assert!(line.starts_with(|character: char| character.is_ascii_digit()));
    }
    assert_eq!(contents.lines().count(), 2);
}

#[test]
fn initialize_rejects_incompatible_database_and_preserves_data_and_version() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home_path = temp.path().join("home");
    write_isolated_daemon_config(&home_path);
    let node_id = {
        let mut runtime = DaemonRuntime::initialize(Some(&home_path)).expect("initialize runtime");
        let node_id = runtime.node_id().to_owned();
        runtime.shutdown().expect("shutdown runtime");
        node_id
    };
    let database_path = home_path.join("data").join("nexcab.sqlite");
    {
        let connection = Connection::open(&database_path).expect("open database");
        connection
            .execute_batch(
                "DROP TABLE directory_snapshots;
                 CREATE TABLE directory_snapshots (x TEXT);
                 INSERT INTO directory_snapshots (x) VALUES ('keep');
                 PRAGMA user_version = 0;",
            )
            .expect("replace snapshot table with incompatible schema");
    }

    let error = DaemonRuntime::initialize(Some(&home_path))
        .expect_err("incompatible database must be rejected");
    assert!(matches!(
        error,
        RuntimeError::Storage(StoreError::Storage(StorageError::IncompatibleSchema {
            table: "directory_snapshots",
            ..
        }))
    ));

    {
        let connection = Connection::open(&database_path).expect("reopen database");
        let version: i64 = connection
            .query_row("PRAGMA user_version", [], |row| row.get(0))
            .expect("read user_version");
        assert_eq!(version, 0);
        let columns: Vec<String> = connection
            .prepare("PRAGMA table_info(directory_snapshots)")
            .expect("prepare table_info")
            .query_map([], |row| row.get(1))
            .expect("query table_info")
            .collect::<Result<_, _>>()
            .expect("collect columns");
        assert_eq!(columns, vec!["x".to_owned()]);
        let kept: String = connection
            .query_row("SELECT x FROM directory_snapshots", [], |row| row.get(0))
            .expect("read original row");
        assert_eq!(kept, "keep");
    }

    {
        let connection = Connection::open(&database_path).expect("open database to repair");
        connection
            .execute_batch(
                "DROP TABLE directory_snapshots;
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
        DaemonRuntime::initialize(Some(&home_path)).expect("initialize after schema repair");
    assert_eq!(recovered.node_id(), node_id);
    assert_eq!(recovered.schema_version(), 5);
    recovered
        .store()
        .expect("open store after repair")
        .load_all()
        .expect("load snapshots after repair");
    recovered.shutdown().expect("shutdown recovered runtime");
}

#[test]
fn initialize_rejects_invalid_service_file_and_recovers_without_modifying_it() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home_path = temp.path().join("home");
    write_isolated_daemon_config(&home_path);
    let mut initial = DaemonRuntime::initialize(Some(&home_path)).expect("initial runtime");
    initial.shutdown().expect("shutdown initial runtime");
    let invalid_path = home_path.join("services").join("web.toml");
    std::fs::write(&invalid_path, "entries = [").expect("write invalid services file");

    let error = DaemonRuntime::initialize(Some(&home_path))
        .expect_err("invalid service configuration must fail initialization");
    assert!(
        matches!(error, RuntimeError::Services(_)),
        "unexpected error: {error:?}"
    );
    assert_eq!(
        std::fs::read_to_string(&invalid_path).expect("invalid file remains"),
        "entries = ["
    );

    std::fs::remove_file(&invalid_path).expect("remove invalid services file");
    let mut recovered = DaemonRuntime::initialize(Some(&home_path)).expect("initialize after fix");
    assert_eq!(recovered.schema_version(), 5);
    assert_eq!(recovered.services().snapshot_version(), 0);
    recovered.shutdown().expect("shutdown recovered runtime");
}

#[test]
fn restart_allocates_higher_directory_publication_version() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home_path = temp.path().join("home");
    write_isolated_daemon_config(&home_path);
    let version = |home: &Path| -> i64 {
        Connection::open(home.join("data").join("nexcab.sqlite"))
            .expect("open db")
            .query_row(
                "SELECT version FROM local_directory_publications LIMIT 1",
                [],
                |row| row.get(0),
            )
            .expect("read publication version")
    };

    let mut first = DaemonRuntime::initialize(Some(&home_path)).expect("first initialize");
    first
        .publish_directory_at_startup()
        .expect("first startup publish");
    first.shutdown().expect("shutdown first");
    let first_version = version(&home_path);
    assert_eq!(first_version, 1);

    // Restart with unchanged TOML content must allocate a strictly higher
    // persisted version before the node can serve directory requests.
    let mut second = DaemonRuntime::initialize(Some(&home_path)).expect("second initialize");
    second
        .publish_directory_at_startup()
        .expect("second startup publish");
    second.shutdown().expect("shutdown second");
    let second_version = version(&home_path);
    assert!(
        second_version > first_version,
        "restart must increment directory version: first={first_version} second={second_version}"
    );

    let mut third = DaemonRuntime::initialize(Some(&home_path)).expect("third initialize");
    third
        .publish_directory_at_startup()
        .expect("third startup publish");
    third.shutdown().expect("shutdown third");
    let third_version = version(&home_path);
    assert!(
        third_version > second_version,
        "each restart must increment directory version: second={second_version} third={third_version}"
    );
}

#[test]
fn startup_rejects_exhausted_directory_version_without_regressing_it() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home_path = temp.path().join("home");
    write_isolated_daemon_config(&home_path);
    let mut runtime = DaemonRuntime::initialize(Some(&home_path)).expect("initialize");
    runtime
        .publish_directory_at_startup()
        .expect("startup publish");
    runtime.shutdown().expect("shutdown");

    let db_path = home_path.join("data").join("nexcab.sqlite");
    Connection::open(&db_path)
        .expect("open db")
        .execute(
            "UPDATE local_directory_publications SET version = ?1",
            [i64::MAX],
        )
        .expect("exhaust version");

    let mut restarted =
        DaemonRuntime::initialize(Some(&home_path)).expect("reopen runtime at exhausted version");
    let error = restarted
        .publish_directory_at_startup()
        .expect_err("startup publication at exhausted version must fail explicitly");
    assert!(
        matches!(error, RuntimeError::DirectorySync(_)),
        "unexpected error: {error:?}"
    );
    assert!(
        error.to_string().contains("cannot be incremented further"),
        "unexpected message: {error}"
    );
    restarted.shutdown().expect("shutdown");
    let persisted: i64 = Connection::open(&db_path)
        .expect("open db")
        .query_row(
            "SELECT version FROM local_directory_publications LIMIT 1",
            [],
            |row| row.get(0),
        )
        .expect("read version");
    assert_eq!(
        persisted,
        i64::MAX,
        "failed startup must not regress version"
    );
}

#[test]
fn publish_directory_at_startup_until_retries_contention_and_publishes_once() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home_path = temp.path().join("home");
    write_isolated_daemon_config(&home_path);
    let mut runtime = DaemonRuntime::initialize(Some(&home_path)).expect("initialize runtime");

    // An external writer holds the same BEGIN IMMEDIATE write lock the
    // startup publication needs and releases it after a short hold, exactly
    // like a transient concurrent writer.
    let db_path = home_path.join("data").join("nexcab.sqlite");
    let (held_tx, held_rx) = mpsc::channel();
    let (done_tx, done_rx) = mpsc::channel();
    let lock_path = db_path.clone();
    let releaser = thread::spawn(move || {
        let connection = Connection::open(&lock_path).expect("open lock connection");
        connection
            .execute_batch("BEGIN IMMEDIATE")
            .expect("acquire BEGIN IMMEDIATE write lock");
        held_tx.send(()).expect("signal write lock held");
        thread::sleep(Duration::from_millis(150));
        connection
            .execute_batch("ROLLBACK")
            .expect("release write lock");
        done_tx.send(()).expect("signal write lock released");
    });
    held_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("external write lock acquired within timeout");

    let started = Instant::now();
    let outcome = runtime
        .publish_directory_at_startup_until(Instant::now() + Duration::from_secs(3), || false)
        .expect("bounded startup publication must succeed once the lock releases")
        .expect("the stop predicate never fires");
    assert!(
        matches!(outcome, PublishOutcome::Published { version: 1, .. }),
        "exactly one higher version must be persisted: {outcome:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "the bounded retry must return inside its deadline"
    );

    done_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("external write lock released within timeout");
    releaser.join().expect("write lock thread");

    // Retries never advance the version more than once: one row at version 1
    // and exactly one success log line.
    let connection = Connection::open(&db_path).expect("open db");
    let count: i64 = connection
        .query_row(
            "SELECT COUNT(*) FROM local_directory_publications",
            [],
            |row| row.get(0),
        )
        .expect("count publication rows");
    assert_eq!(
        count, 1,
        "retries must not advance the version more than once"
    );
    let version: i64 = connection
        .query_row(
            "SELECT version FROM local_directory_publications LIMIT 1",
            [],
            |row| row.get(0),
        )
        .expect("read version");
    assert_eq!(version, 1);
    let published_lines = read_log(&home_path)
        .lines()
        .filter(|line| line.contains("directory published:"))
        .count();
    assert_eq!(
        published_lines, 1,
        "the success log is written exactly once"
    );

    runtime.shutdown().expect("shutdown runtime");
}
