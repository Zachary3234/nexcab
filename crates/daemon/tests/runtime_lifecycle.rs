//! Integration tests for daemon startup, restart, and shutdown lifecycle.

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use nexcab_daemon::directory_store::StoreError;
use nexcab_daemon::directory_sync::PublishOutcome;
use nexcab_daemon::identity::Identity;
use nexcab_daemon::identity::NODE_KEY_FILE_NAME;
use nexcab_daemon::logging::{Logger, REDACTED_PLACEHOLDER};
use nexcab_daemon::runtime::{DaemonRuntime, INITIAL_CONFIG_CONTENT, RuntimeError};
use nexcab_daemon::storage::{
    DatabasePreflight, StorageError, create_database, open_component_database, open_database,
    register_database_identity,
};
use nexcab_protocol::framing::NodeFrameDecoder;
use nexcab_protocol::message::{DirectoryUpdate, NodeMessage, decode_message};
use rusqlite::Connection;

#[path = "common/ports.rs"]
mod ports;
use ports::free_port;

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

/// Writes a config with separate loopback ports for parallel tests.
fn write_isolated_daemon_config(home_path: &Path) -> String {
    nexcab_platform::ensure_directory(home_path, nexcab_platform::DirectoryPolicy::OwnerOnly)
        .expect("private directory");
    let config_path = home_path.join("config.toml");
    let config = default_isolated_config();
    std::fs::write(&config_path, &config).expect("write isolated daemon config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&config_path, std::fs::Permissions::from_mode(0o600))
            .expect("private config");
    }
    config
}

fn default_isolated_config() -> String {
    let node_port = free_port();
    let gateway_port = free_port();
    format!(
        "[daemon]\nport = {node_port}\nlisten = [\"127.0.0.1\"]\ngateway = \"127.0.0.1:{gateway_port}\"\n"
    )
}

fn write_config(home: &Path, content: &str) {
    let path = home.join("config.toml");
    fs::write(&path, content).expect("write config");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("private config");
    }
}

fn ensure_private_dir(path: &Path) {
    nexcab_platform::ensure_directory(path, nexcab_platform::DirectoryPolicy::OwnerOnly)
        .expect("private directory");
}

fn db_path(home: &Path) -> PathBuf {
    home.join("data").join("nexcab.sqlite")
}

fn key_path(home: &Path) -> PathBuf {
    home.join("identity").join(NODE_KEY_FILE_NAME)
}

#[allow(clippy::result_large_err)]
fn initialize_home_preserving_cleanup(home: &Path) -> Result<DaemonRuntime, RuntimeError> {
    DaemonRuntime::initialize(Some(home))
}

fn make_initialized_home(temp: &Path, name: &str) -> (PathBuf, String) {
    let home = temp.join(name);
    write_isolated_daemon_config(&home);
    let mut runtime = DaemonRuntime::initialize(Some(&home)).expect("initialize fixture");
    let node_id = runtime.node_id().to_owned();
    runtime.shutdown().expect("shutdown fixture");
    (home, node_id)
}

fn sidecar_paths(path: &Path) -> [PathBuf; 3] {
    ["-journal", "-wal", "-shm"].map(|suffix| {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        PathBuf::from(name)
    })
}

fn assert_no_sidecars(path: &Path) {
    for sidecar in sidecar_paths(path) {
        assert!(
            !sidecar.exists(),
            "unexpected sidecar {}",
            sidecar.display()
        );
    }
}

#[test]
fn daemon_config_logs_gateway_exposure_warning() {
    let temp = tempfile::tempdir().expect("temp directory");
    let daemon_home = temp.path().join("daemon-home");
    nexcab_platform::ensure_directory(&daemon_home, nexcab_platform::DirectoryPolicy::OwnerOnly)
        .expect("private directory");
    let config_path = daemon_home.join("config.toml");
    let node_port = free_port();
    std::fs::write(
        &config_path,
        format!("[daemon]\nport = {node_port}\nlisten = [\"127.0.0.1\"]\ngateway = \"192.168.1.20:5080\"\n"),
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
}

#[test]
fn initialize_creates_private_layout_migrated_storage_and_keyless_log() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home_path = temp.path().join("home");
    let expected_config = write_isolated_daemon_config(&home_path);
    let mut runtime =
        DaemonRuntime::initialize(Some(&home_path)).expect("initialize daemon runtime");

    let home = runtime.home();
    assert_eq!(home.root(), home_path.as_path());
    assert_eq!(home.config_path(), home_path.join("config.toml"));
    assert_eq!(runtime.schema_version(), 1);
    assert!(home.identity_dir().is_dir());
    assert!(home.services_dir().is_dir());
    assert!(home.data_dir().is_dir());
    assert!(home.logs_dir().is_dir());
    assert!(home.cache_dir().is_dir());
    assert!(home.database_path().is_file());
    assert_eq!(
        std::fs::read_to_string(home.config_path()).expect("read config"),
        expected_config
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
    assert!(log.contains("schema_version=1"));
    assert!(
        log.contains("daemon name: "),
        "fresh template must report the display-only system host name: {log}"
    );
    assert!(
        log.contains("node enrollment listening: 127.0.0.1:"),
        "isolated config must bind the loopback node listener: {log}"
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
    assert_eq!(restarted.schema_version(), 1);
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

    let custom_config = format!(
        "# custom configuration\nsetting = 1\n{}\n[extension]\nname = \"keep\"\n",
        default_isolated_config(),
    );
    std::fs::write(home_path.join("config.toml"), &custom_config).expect("write custom config");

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
    drop(connection);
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

#[test]
fn new_database_binds_local_identity_and_creates_owner_only_lock() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home = temp.path().join("home");
    let mut runtime = DaemonRuntime::initialize(Some(&home)).expect("initialize");
    let node_id = runtime.node_id().to_owned();
    let lock = home.join("data").join("nexcab.lock");
    assert!(lock.is_file(), "instance lock file must exist");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&lock)
            .expect("lock metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
    }
    let connection = Connection::open(db_path(&home)).expect("open db");
    let stored: String = connection
        .query_row("SELECT node_id FROM local_identity", [], |row| row.get(0))
        .expect("local_identity row");
    assert_eq!(stored, node_id);
    let version: i64 = connection
        .query_row("PRAGMA user_version", [], |row| row.get(0))
        .expect("version");
    let marker: i64 = connection
        .query_row("PRAGMA application_id", [], |row| row.get(0))
        .expect("marker");
    assert_eq!(version, 1);
    assert_eq!(marker, 1_314_407_234);
    let [journal, wal, shm] = sidecar_paths(&db_path(&home));
    assert!(!journal.exists());
    assert!(wal.is_file() && shm.is_file());
    drop(connection);
    runtime.shutdown().expect("shutdown");
    assert_no_sidecars(&db_path(&home));
}

#[test]
fn shutdown_cannot_certify_a_clean_database_while_an_external_snapshot_survives() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home = temp.path().join("wal-reader");
    write_isolated_daemon_config(&home);
    let mut runtime = DaemonRuntime::initialize(Some(&home)).expect("initialize");
    let path = db_path(&home);
    let observer = Connection::open(&path).expect("external reader");
    observer
        .execute_batch("BEGIN DEFERRED; SELECT node_id FROM local_identity")
        .expect("pin WAL snapshot");
    runtime
        .publish_directory_at_startup()
        .expect("commit with reader");
    runtime
        .shutdown()
        .expect_err("reader prevents final cleanup");
    let [journal, wal, shm] = sidecar_paths(&path);
    assert!(!journal.exists());
    assert!(wal.is_file() && shm.is_file());
    observer
        .execute_batch("ROLLBACK")
        .expect("release snapshot");
    drop(observer);
    assert_no_sidecars(&path);
    let clean = DatabasePreflight::open(&path).expect("closed cleanly");
    assert_eq!(clean.schema_version(), 1);
}

#[cfg(unix)]
#[test]
fn committed_database_can_reopen_with_its_private_staging_link() {
    let temp = tempfile::tempdir().unwrap();
    let (home, expected) = make_initialized_home(temp.path(), "published");
    let db = db_path(&home);
    let staging = db.with_file_name(".nexcab-tmp-residual.tmp");
    fs::hard_link(&db, &staging).unwrap();
    let mut runtime = DaemonRuntime::initialize(Some(&home)).unwrap();
    assert_eq!(runtime.node_id(), expected);
    runtime.publish_directory_at_startup().unwrap();
    runtime.shutdown().unwrap();
    assert!(staging.is_file());
    assert_no_sidecars(&db);
}

#[test]
fn instance_lock_is_exclusive_and_released_on_shutdown() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home = temp.path().join("home");
    write_isolated_daemon_config(&home);
    let mut runtime = DaemonRuntime::initialize(Some(&home)).expect("first instance");
    let log_before = fs::read(home.join("logs").join("nexcabd.log")).expect("log");
    let db_before = fs::read(db_path(&home)).expect("db");
    let key_before = fs::read(key_path(&home)).expect("key");
    let config_before = fs::read(home.join("config.toml")).expect("config");

    let error = DaemonRuntime::initialize(Some(&home)).expect_err("second instance must fail");
    assert!(
        matches!(error, RuntimeError::Lock(_)),
        "unexpected error: {error:?}"
    );
    assert!(error.to_string().contains("already held"), "{error:?}");
    assert_eq!(
        fs::read(home.join("logs").join("nexcabd.log")).expect("log"),
        log_before
    );
    assert_eq!(fs::read(db_path(&home)).expect("db"), db_before);
    assert_eq!(fs::read(key_path(&home)).expect("key"), key_before);
    assert_eq!(
        fs::read(home.join("config.toml")).expect("config"),
        config_before
    );

    runtime.shutdown().expect("shutdown");
    let lock_path = home.join("data").join("nexcab.lock");
    assert!(lock_path.is_file(), "lock file is not auto-deleted");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o666))
            .expect("widen lock permissions");
        let error = DaemonRuntime::initialize(Some(&home)).expect_err("insecure lock rejected");
        assert!(
            matches!(error, RuntimeError::Lock(_)),
            "unexpected error: {error:?}"
        );
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600))
            .expect("restore lock permissions");
    }
    let mut restarted = DaemonRuntime::initialize(Some(&home)).expect("lock released");
    restarted.shutdown().expect("shutdown restarted");
}

#[cfg(unix)]
#[test]
fn symlinked_home_or_data_is_rejected_before_lock_or_any_write() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().expect("temp directory");
    let other = temp.path().join("other");
    ensure_private_dir(&other);
    ensure_private_dir(&other.join("data"));
    fs::write(other.join("data").join("marker"), b"keep").expect("marker");

    let home = temp.path().join("home");
    ensure_private_dir(&home);
    symlink(other.join("data"), home.join("data")).expect("data symlink");
    let error = initialize_home_preserving_cleanup(&home).expect_err("data symlink rejected");
    assert!(
        matches!(error, RuntimeError::Home(_)),
        "unexpected error: {error:?}"
    );
    assert!(!other.join("data").join("nexcab.lock").exists());
    assert!(!home.join("config.toml").exists());
    assert!(!home.join("identity").exists());
    assert!(!home.join("services").exists());
    assert_eq!(
        fs::read(other.join("data").join("marker")).expect("marker"),
        b"keep"
    );

    let real_home = temp.path().join("real-home");
    ensure_private_dir(&real_home);
    let linked_home = temp.path().join("linked-home");
    symlink(&real_home, &linked_home).expect("home symlink");
    let error =
        initialize_home_preserving_cleanup(&linked_home).expect_err("home symlink rejected");
    assert!(
        matches!(error, RuntimeError::Home(_)),
        "unexpected error: {error:?}"
    );
    assert!(!real_home.join("data").exists());
    assert!(!real_home.join("config.toml").exists());
}

#[test]
fn existing_database_identity_missing_or_corrupt_is_rejected_without_generation() {
    let temp = tempfile::tempdir().expect("temp directory");
    for case in ["missing_key", "missing_dir", "corrupt_key", "insecure_key"] {
        let (home, _) = make_initialized_home(temp.path(), &format!("identity-{case}"));
        let key = key_path(&home);
        let log_before = fs::read(home.join("logs").join("nexcabd.log")).expect("log");
        let db_before = fs::read(db_path(&home)).expect("db");
        let config_before = fs::read(home.join("config.toml")).expect("config");
        match case {
            "missing_key" => fs::remove_file(&key).expect("remove key"),
            "missing_dir" => {
                fs::remove_dir_all(home.join("identity")).expect("remove identity dir")
            }
            "corrupt_key" => fs::write(&key, b"not a key").expect("corrupt key"),
            #[cfg(windows)]
            "insecure_key" => {
                // A second hard link violates the Windows private-key policy.
                fs::hard_link(&key, home.join("extra-key-link")).expect("link key");
            }
            #[cfg(unix)]
            "insecure_key" => {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).expect("widen key");
            }
            _ => unreachable!(),
        }
        let key_after_corruption = fs::read(&key).ok();
        let error = initialize_home_preserving_cleanup(&home).expect_err("identity rejected");
        assert!(
            matches!(error, RuntimeError::Identity(_)),
            "{case}: unexpected error {error:?}"
        );
        assert_eq!(
            fs::read(&key).ok(),
            key_after_corruption,
            "{case}: key changed"
        );
        assert_eq!(
            fs::read(home.join("logs").join("nexcabd.log")).expect("log"),
            log_before
        );
        assert_eq!(fs::read(db_path(&home)).expect("db"), db_before);
        assert_eq!(
            fs::read(home.join("config.toml")).expect("config"),
            config_before
        );
        if case == "missing_key" {
            assert!(!key.exists());
        }
    }
}

#[test]
fn ownership_mismatch_is_rejected_on_every_restart_and_never_overwritten() {
    let temp = tempfile::tempdir().expect("temp directory");
    let (home, node_id) = make_initialized_home(temp.path(), "ownership");
    let other = "b3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567";
    {
        let connection = Connection::open(db_path(&home)).expect("open db");
        connection
            .execute("UPDATE local_identity SET node_id = ?1", [other])
            .expect("change ownership");
    }
    let db_before = fs::read(db_path(&home)).expect("db");
    let key_before = fs::read(key_path(&home)).expect("key");
    let config_before = fs::read(home.join("config.toml")).expect("config");
    let log_before = fs::read(home.join("logs").join("nexcabd.log")).expect("log");
    for attempt in 0..2 {
        let error = initialize_home_preserving_cleanup(&home).expect_err("mismatch rejected");
        assert!(
            matches!(error, RuntimeError::OwnershipMismatch { .. }),
            "attempt {attempt}: unexpected error {error:?}"
        );
        assert_eq!(fs::read(db_path(&home)).expect("db"), db_before);
        assert_eq!(fs::read(key_path(&home)).expect("key"), key_before);
        assert_eq!(
            fs::read(home.join("config.toml")).expect("config"),
            config_before
        );
        assert_eq!(
            fs::read(home.join("logs").join("nexcabd.log")).expect("log"),
            log_before
        );
    }
    let connection = Connection::open(db_path(&home)).expect("open db");
    let stored: String = connection
        .query_row("SELECT node_id FROM local_identity", [], |row| row.get(0))
        .expect("stored identity");
    assert_eq!(stored, other);
    connection
        .execute("UPDATE local_identity SET node_id = ?1", [&node_id])
        .expect("restore ownership");
    drop(connection);
    let mut recovered = DaemonRuntime::initialize(Some(&home)).expect("matching restart succeeds");
    recovered.shutdown().expect("shutdown");
}

#[test]
fn structure_failure_precedes_missing_identity() {
    let temp = tempfile::tempdir().expect("temp directory");
    let (home, _) = make_initialized_home(temp.path(), "structure-first");
    fs::remove_file(key_path(&home)).expect("remove key");
    {
        let connection = Connection::open(db_path(&home)).expect("open db");
        connection
            .execute_batch("DROP TABLE local_identity;")
            .expect("drop identity table");
    }
    let log_before = fs::read(home.join("logs").join("nexcabd.log")).expect("log");
    let config_before = fs::read(home.join("config.toml")).expect("config");
    let db_before = fs::read(db_path(&home)).expect("db");
    let error = initialize_home_preserving_cleanup(&home).expect_err("structure failure wins");
    assert!(
        matches!(
            error,
            RuntimeError::Storage(StoreError::Storage(StorageError::IncompatibleSchema { .. }))
        ),
        "unexpected error: {error:?}"
    );
    assert!(!key_path(&home).exists(), "identity must not be generated");
    assert_eq!(
        fs::read(home.join("logs").join("nexcabd.log")).expect("log"),
        log_before
    );
    assert_eq!(
        fs::read(home.join("config.toml")).expect("config"),
        config_before
    );
    assert_eq!(fs::read(db_path(&home)).expect("db"), db_before);
}

#[cfg(unix)]
#[test]
fn existing_database_with_group_access_is_rejected_before_startup_writes() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().unwrap();
    let (home, _) = make_initialized_home(temp.path(), "private-store");
    let path = db_path(&home);
    let original = fs::read(&path).unwrap();
    let log = read_log(&home);
    fs::set_permissions(&path, fs::Permissions::from_mode(0o640)).unwrap();
    let failure = initialize_home_preserving_cleanup(&home).unwrap_err();
    assert!(matches!(
        failure,
        RuntimeError::Storage(StoreError::Storage(StorageError::ConnectionConfig { .. }))
    ));
    assert_eq!(read_log(&home), log);
    assert_eq!(fs::read(&path).unwrap(), original);
    assert_no_sidecars(&path);
    assert_eq!(
        fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o640
    );
}

#[test]
fn existing_sidecar_rejected_without_log_changes_and_orphan_sidecar_before_layout() {
    let temp = tempfile::tempdir().expect("temp directory");
    let (home, _) = make_initialized_home(temp.path(), "sidecar");
    let log_before = fs::read(home.join("logs").join("nexcabd.log")).expect("log");
    let config_before = fs::read(home.join("config.toml")).expect("config");
    let db_before = fs::read(db_path(&home)).expect("db");
    let journal = home.join("data").join("nexcab.sqlite-journal");
    fs::write(&journal, b"partial journal").expect("journal");
    let error = initialize_home_preserving_cleanup(&home).expect_err("sidecar rejected");
    assert!(
        matches!(
            error,
            RuntimeError::Storage(StoreError::Storage(StorageError::SidecarPresent { .. }))
        ),
        "unexpected error: {error:?}"
    );
    assert_eq!(
        fs::read(home.join("logs").join("nexcabd.log")).expect("log"),
        log_before
    );
    assert_eq!(
        fs::read(home.join("config.toml")).expect("config"),
        config_before
    );
    assert_eq!(fs::read(db_path(&home)).expect("db"), db_before);
    assert!(journal.exists(), "sidecar must remain untouched");
    fs::remove_file(&journal).expect("remove journal");
    let mut recovered = DaemonRuntime::initialize(Some(&home)).expect("recover after cleanup");
    recovered.shutdown().expect("shutdown");

    let partial = temp.path().join("partial");
    ensure_private_dir(&partial);
    ensure_private_dir(&partial.join("data"));
    fs::write(
        partial.join("data").join("nexcab.sqlite-journal"),
        b"orphan",
    )
    .expect("orphan");
    let error = initialize_home_preserving_cleanup(&partial).expect_err("orphan rejected");
    assert!(
        matches!(
            error,
            RuntimeError::Storage(StoreError::Storage(StorageError::OrphanSidecar { .. }))
        ),
        "unexpected error: {error:?}"
    );
    assert!(!partial.join("config.toml").exists());
    assert!(!partial.join("identity").exists());
    assert!(!partial.join("services").exists());
    assert!(!partial.join("logs").exists());
    assert!(!partial.join("cache").exists());
    assert!(!db_path(&partial).exists());
    assert!(partial.join("data").join("nexcab.lock").exists());
    assert!(partial.join("data").join("nexcab.sqlite-journal").exists());
}

#[test]
fn existing_config_and_service_errors_reject_before_log_and_writes() {
    let temp = tempfile::tempdir().expect("temp directory");
    let (home, _) = make_initialized_home(temp.path(), "bad-config");
    let log_before = fs::read(home.join("logs").join("nexcabd.log")).expect("log");
    let db_before = fs::read(db_path(&home)).expect("db");
    let key_before = fs::read(key_path(&home)).expect("key");
    for (invalid, expected) in [
        ("[daemon\nbroken", "config TOML parse error"),
        ("# Old placeholder\n", "config requires a [daemon] table"),
        (
            "[daemon]\n[node]\n",
            "unsupported prototype config section [node]",
        ),
        (
            "[daemon]\n[gateway]\n",
            "unsupported prototype config section [gateway]",
        ),
    ] {
        write_config(&home, invalid);
        let error = initialize_home_preserving_cleanup(&home).expect_err("config rejected");
        assert!(
            matches!(error, RuntimeError::Config(_)) && error.to_string().contains(expected),
            "unexpected error: {error:?}"
        );
        assert_eq!(
            fs::read(home.join("logs").join("nexcabd.log")).expect("log"),
            log_before
        );
        assert_eq!(fs::read(db_path(&home)).expect("db"), db_before);
        assert_eq!(fs::read(key_path(&home)).expect("key"), key_before);
        assert_eq!(
            fs::read(home.join("config.toml")).expect("config"),
            invalid.as_bytes()
        );
    }

    let (home, _) = make_initialized_home(temp.path(), "bad-service");
    let log_before = fs::read(home.join("logs").join("nexcabd.log")).expect("log");
    let db_before = fs::read(db_path(&home)).expect("db");
    fs::write(home.join("services").join("web.toml"), "entries = [").expect("bad service");
    let error = initialize_home_preserving_cleanup(&home).expect_err("service rejected");
    assert!(
        matches!(error, RuntimeError::Services(_)),
        "unexpected error: {error:?}"
    );
    assert_eq!(
        fs::read(home.join("logs").join("nexcabd.log")).expect("log"),
        log_before
    );
    assert_eq!(fs::read(db_path(&home)).expect("db"), db_before);
    assert_eq!(
        fs::read_to_string(home.join("services").join("web.toml")).expect("service"),
        "entries = ["
    );
}

#[test]
fn existing_unsafe_services_dir_rejects_after_ownership_check() {
    let temp = tempfile::tempdir().expect("temp directory");
    let (home, _) = make_initialized_home(temp.path(), "unsafe-services");
    let log_before = fs::read(home.join("logs").join("nexcabd.log")).expect("log");
    let db_before = fs::read(db_path(&home)).expect("db");
    fs::remove_dir_all(home.join("services")).expect("remove services");
    fs::write(home.join("services"), b"not a dir").expect("services file");
    let error = initialize_home_preserving_cleanup(&home).expect_err("unsafe services rejected");
    assert!(
        matches!(error, RuntimeError::Home(_)),
        "unexpected error: {error:?}"
    );
    assert_eq!(
        fs::read(home.join("logs").join("nexcabd.log")).expect("log"),
        log_before
    );
    assert_eq!(fs::read(db_path(&home)).expect("db"), db_before);

    // Ownership mismatch takes priority over the directory check.
    {
        let connection = Connection::open(db_path(&home)).expect("open db");
        connection
            .execute(
                "UPDATE local_identity SET node_id = ?1",
                ["b3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567"],
            )
            .expect("mismatch");
    }
    let db_mismatch = fs::read(db_path(&home)).expect("db");
    let error = initialize_home_preserving_cleanup(&home).expect_err("ownership wins");
    assert!(
        matches!(error, RuntimeError::OwnershipMismatch { .. }),
        "unexpected error: {error:?}"
    );
    assert_eq!(fs::read(db_path(&home)).expect("db"), db_mismatch);
}

#[test]
fn existing_missing_services_logs_cache_are_created_at_first_visible_write_only() {
    let temp = tempfile::tempdir().expect("temp directory");
    let (home, node_id) = make_initialized_home(temp.path(), "missing-dirs");
    fs::remove_dir_all(home.join("services")).expect("remove services");
    fs::remove_dir_all(home.join("logs")).expect("remove logs");
    fs::remove_dir_all(home.join("cache")).expect("remove cache");
    let config_before = fs::read(home.join("config.toml")).expect("config");
    let key_before = fs::read(key_path(&home)).expect("key");
    let mut runtime = DaemonRuntime::initialize(Some(&home)).expect("existing partial layout");
    assert_eq!(runtime.node_id(), node_id);
    assert!(!runtime.identity().created());
    assert_eq!(runtime.schema_version(), 1);
    assert!(home.join("services").is_dir());
    assert!(home.join("logs").is_dir());
    assert!(home.join("cache").is_dir());
    assert!(home.join("logs").join("nexcabd.log").is_file());
    assert_eq!(
        fs::read(home.join("config.toml")).expect("config"),
        config_before
    );
    assert_eq!(fs::read(key_path(&home)).expect("key"), key_before);
    assert!(read_log(&home).contains("identity loaded"));
    assert!(read_log(&home).contains("schema_version=1"));
    runtime.shutdown().expect("shutdown");
}

#[test]
fn post_first_visible_listener_failure_preserves_database_config_and_log() {
    let temp = tempfile::tempdir().expect("temp directory");
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind blocking port");
    let port = listener.local_addr().expect("addr").port();
    let gateway_port = free_port();
    let home = temp.path().join("listener-home");
    ensure_private_dir(&home);
    write_config(
        &home,
        &format!(
            "[daemon]\nport = {port}\nlisten = [\"127.0.0.1\"]\ngateway = \"127.0.0.1:{gateway_port}\"\n"
        ),
    );
    let config_before = fs::read(home.join("config.toml")).expect("config");
    let error = initialize_home_preserving_cleanup(&home).expect_err("bind must fail");
    assert!(
        matches!(error, RuntimeError::NodeService(_)),
        "unexpected error: {error:?}"
    );
    assert_no_sidecars(&db_path(&home));
    assert_eq!(
        fs::read(home.join("config.toml")).expect("config"),
        config_before
    );
    assert!(
        db_path(&home).is_file(),
        "committed database must be retained"
    );
    assert!(key_path(&home).is_file(), "identity must be retained");
    assert!(home.join("logs").join("nexcabd.log").is_file());
    assert!(read_log(&home).contains("startup: home"));
    let node_id = Identity::load_existing(&home.join("identity"))
        .expect("identity still valid")
        .node_id()
        .to_owned();
    drop(listener);
    let mut restarted = DaemonRuntime::initialize(Some(&home)).expect("retry after port free");
    assert_eq!(restarted.node_id(), node_id);
    restarted.shutdown().expect("shutdown");
    assert_no_sidecars(&db_path(&home));

    let connection = Connection::open(db_path(&home)).expect("open db");
    let stored: String = connection
        .query_row("SELECT node_id FROM local_identity", [], |row| row.get(0))
        .expect("local_identity");
    assert_eq!(stored, node_id);
    drop(connection);
    assert_no_sidecars(&db_path(&home));
}

#[test]
fn new_partial_layout_preserves_existing_config_identity_and_rejects_invalid_config_precommit() {
    let temp = tempfile::tempdir().expect("temp directory");
    let home = temp.path().join("partial-new");
    ensure_private_dir(&home);
    write_config(&home, &default_isolated_config());
    let config_before = fs::read(home.join("config.toml")).expect("config");
    let identity = Identity::load_or_create(&home.join("identity")).expect("existing identity");
    let node_id = identity.node_id().to_owned();
    let key_before = fs::read(key_path(&home)).expect("key");
    let mut runtime = DaemonRuntime::initialize(Some(&home)).expect("partial new layout");
    assert_eq!(runtime.node_id(), node_id);
    assert!(!runtime.identity().created());
    assert_eq!(
        fs::read(home.join("config.toml")).expect("config"),
        config_before
    );
    assert_eq!(fs::read(key_path(&home)).expect("key"), key_before);
    let connection = Connection::open(db_path(&home)).expect("open db");
    let stored: String = connection
        .query_row("SELECT node_id FROM local_identity", [], |row| row.get(0))
        .expect("local_identity");
    assert_eq!(stored, node_id);
    drop(connection);
    runtime.shutdown().expect("shutdown");

    let broken = temp.path().join("broken-new");
    ensure_private_dir(&broken);
    write_config(&broken, "[daemon\nbroken");
    let config_before = fs::read(broken.join("config.toml")).expect("config");
    let error = initialize_home_preserving_cleanup(&broken).expect_err("invalid config fails");
    assert!(
        matches!(error, RuntimeError::Config(_)),
        "unexpected error: {error:?}"
    );
    assert!(
        !db_path(&broken).exists(),
        "database target must not be created"
    );
    assert!(
        !key_path(&broken).exists(),
        "identity key must not be created"
    );
    assert_eq!(
        fs::read(broken.join("config.toml")).expect("config"),
        config_before
    );
    assert!(
        sidecar_paths(&db_path(&broken))
            .iter()
            .all(|sidecar| !sidecar.exists())
    );
}

#[test]
fn new_partial_layout_symlinked_services_fails_before_database_creation() {
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let temp = tempfile::tempdir().expect("temp directory");
        let home = temp.path().join("bad-layout");
        ensure_private_dir(&home);
        write_config(&home, &default_isolated_config());
        let target = temp.path().join("target");
        ensure_private_dir(&target);
        symlink(&target, home.join("services")).expect("services symlink");
        let config_before = fs::read(home.join("config.toml")).expect("config");
        let error = initialize_home_preserving_cleanup(&home).expect_err("unsafe layout fails");
        assert!(
            matches!(error, RuntimeError::Home(_)),
            "unexpected error: {error:?}"
        );
        assert!(!db_path(&home).exists());
        assert!(
            !key_path(&home).exists(),
            "identity key must not be created"
        );
        assert_eq!(
            fs::read(home.join("config.toml")).expect("config"),
            config_before
        );
        assert!(!target.join("any").exists());
    }
}

fn spawn_already_exists_watcher(
    home: PathBuf,
    external_db: PathBuf,
) -> (Arc<AtomicBool>, thread::JoinHandle<()>) {
    let linked = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&linked);
    let handle = thread::spawn(move || {
        let data = home.join("data");
        let target = data.join("nexcab.sqlite");
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if target.exists() {
                break;
            }
            if data.is_dir() {
                let staging_exists = fs::read_dir(&data)
                    .map(|entries| {
                        entries.filter_map(Result::ok).any(|entry| {
                            entry
                                .file_name()
                                .to_string_lossy()
                                .starts_with(".nexcab-tmp-")
                        })
                    })
                    .unwrap_or(false);
                if staging_exists && fs::hard_link(&external_db, &target).is_ok() {
                    flag.store(true, Ordering::SeqCst);
                    break;
                }
            }
            thread::yield_now();
        }
    });
    (linked, handle)
}

#[test]
fn already_exists_defense_rejects_mismatch_and_reuses_matching_external_database() {
    let temp = tempfile::tempdir().expect("temp directory");
    let other = "b3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567";
    for attempt in 0..5 {
        let home = temp.path().join(format!("race-mismatch-{attempt}"));
        write_isolated_daemon_config(&home);
        let external = temp
            .path()
            .join(format!("external-mismatch-{attempt}.sqlite"));
        create_database(&external, other).expect("external db");
        let external_bytes = fs::read(&external).expect("external bytes");
        let (linked, handle) = spawn_already_exists_watcher(home.clone(), external.clone());
        let result = DaemonRuntime::initialize(Some(&home));
        handle.join().expect("watcher");
        if !linked.load(Ordering::SeqCst) {
            continue;
        }
        let error = result.expect_err("mismatched external database must be rejected");
        assert!(
            matches!(error, RuntimeError::OwnershipMismatch { .. }),
            "unexpected error: {error:?}"
        );
        assert_eq!(fs::read(db_path(&home)).expect("target"), external_bytes);
        assert!(home.join("config.toml").is_file());
        assert!(key_path(&home).is_file());
        let leftover_temp = fs::read_dir(home.join("data"))
            .expect("data")
            .filter_map(Result::ok)
            .any(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".nexcab-tmp-")
            });
        assert!(
            !leftover_temp,
            "temp should be removed on controlled cleanup"
        );
        return;
    }
    panic!("could not deterministically trigger AlreadyExists race for mismatch");
}

#[test]
fn already_exists_defense_reuses_matching_external_database_with_same_identity() {
    let temp = tempfile::tempdir().expect("temp directory");
    for attempt in 0..5 {
        let home = temp.path().join(format!("race-match-{attempt}"));
        ensure_private_dir(&home);
        write_config(&home, &default_isolated_config());
        let identity = Identity::load_or_create(&home.join("identity")).expect("identity");
        let node_id = identity.node_id().to_owned();
        let external = temp.path().join(format!("external-match-{attempt}.sqlite"));
        create_database(&external, &node_id).expect("external db");
        let external_bytes = fs::read(&external).expect("external bytes");
        let (linked, handle) = spawn_already_exists_watcher(home.clone(), external.clone());
        let result = DaemonRuntime::initialize(Some(&home));
        handle.join().expect("watcher");
        if !linked.load(Ordering::SeqCst) {
            continue;
        }
        let mut runtime = result.expect("matching external database reuses");
        assert_eq!(runtime.node_id(), node_id);
        assert!(!runtime.identity().created());
        assert_eq!(runtime.schema_version(), 1);
        runtime.shutdown().expect("shutdown");
        assert_eq!(fs::read(db_path(&home)).expect("target"), external_bytes);
        return;
    }
    panic!("could not deterministically trigger AlreadyExists race for match");
}

#[test]
fn component_connection_object_continuity_mismatch_is_rejected() {
    let temp = tempfile::tempdir().expect("temp directory");
    let path_a = temp.path().join("a.sqlite");
    let path_b = temp.path().join("b.sqlite");
    create_database(
        &path_a,
        "a3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567",
    )
    .expect("a");
    create_database(
        &path_b,
        "b3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567",
    )
    .expect("b");
    let preflight = DatabasePreflight::open(&path_a).expect("preflight");
    let object = preflight.file_identity();
    assert!(register_database_identity(&path_a, object).is_err());
    let (writer, _, _) = DatabasePreflight::open(&path_a)
        .expect("second offline preflight")
        .into_connection()
        .expect("start WAL session");
    let registration = register_database_identity(&path_a, object).expect("live registration");
    #[cfg(windows)]
    {
        // The active writer pins the database object on Windows.
        let error = fs::remove_file(&path_a).expect_err("open database is pinned");
        assert_eq!(error.raw_os_error(), Some(32));
    }
    drop(writer);
    assert_no_sidecars(&path_a);
    fs::remove_file(&path_a).expect("remove a");
    fs::rename(&path_b, &path_a).expect("replace path with b");
    let error = open_component_database(&path_a, None).expect_err("wrong object rejected");
    assert!(
        matches!(error, StorageError::FileIdentityMismatch { .. }),
        "unexpected error: {error:?}"
    );
    let error = preflight
        .into_connection()
        .expect_err("main connection recheck rejects");
    assert!(matches!(error, StorageError::FileIdentityMismatch { .. }));
    assert!(open_database(&path_a).is_err());
    drop(registration);
}

#[test]
fn existing_database_missing_config_creates_template_at_first_visible_write() {
    let temp = tempfile::tempdir().expect("temp directory");
    let (home, node_id) = make_initialized_home(temp.path(), "missing-config");
    fs::remove_file(home.join("config.toml")).expect("remove config");
    let log_before = fs::read(home.join("logs").join("nexcabd.log")).expect("log");
    let key_before = fs::read(key_path(&home)).expect("key");
    let db_before = fs::read(db_path(&home)).expect("db");
    let mut runtime = DaemonRuntime::initialize(Some(&home)).expect("initialize without config");
    assert_eq!(runtime.node_id(), node_id);
    assert_eq!(
        fs::read_to_string(home.join("config.toml")).expect("config"),
        INITIAL_CONFIG_CONTENT
    );
    assert_eq!(fs::read(key_path(&home)).expect("key"), key_before);
    assert_eq!(fs::read(db_path(&home)).expect("db"), db_before);
    let log = fs::read(home.join("logs").join("nexcabd.log")).expect("log");
    assert!(log.starts_with(&log_before), "log must append, not rewrite");
    assert!(String::from_utf8_lossy(&log).contains("schema_version=1"));
    runtime.shutdown().expect("shutdown");
}

#[test]
fn corrupt_identity_rejects_before_ownership_mismatch_comparison() {
    let temp = tempfile::tempdir().expect("temp directory");
    let (home, _) = make_initialized_home(temp.path(), "corrupt-vs-mismatch");
    {
        let connection = Connection::open(db_path(&home)).expect("open db");
        connection
            .execute(
                "UPDATE local_identity SET node_id = ?1",
                ["b3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567"],
            )
            .expect("mismatch");
    }
    fs::write(key_path(&home), b"corrupt").expect("corrupt key");
    let error = initialize_home_preserving_cleanup(&home).expect_err("identity stage wins");
    assert!(
        matches!(error, RuntimeError::Identity(_)),
        "identity corruption must reject before ownership comparison: {error:?}"
    );
}
