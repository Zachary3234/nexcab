//! Integration tests for local node identity persistence (CAB-005).

use std::path::PathBuf;

use nexcab_daemon::identity::{Identity, IdentityError, NODE_KEY_FILE_NAME};
use nexcab_transport::NodeKeypair;

fn key_path(dir: &std::path::Path) -> PathBuf {
    dir.join(NODE_KEY_FILE_NAME)
}

fn read_key(dir: &std::path::Path) -> String {
    std::fs::read_to_string(key_path(dir)).expect("read node key file")
}

#[test]
fn first_init_creates_persistent_identity_and_repeated_init_reuses_it() {
    let temp = tempfile::tempdir().expect("temp directory");
    let dir = temp.path().join("identity");

    let first = Identity::load_or_create(&dir).expect("create identity");
    assert!(first.created());
    assert_eq!(first.node_id().len(), 64);
    assert!(first.node_id().bytes().all(|byte| byte.is_ascii_hexdigit()));
    assert!(
        first
            .node_id()
            .bytes()
            .all(|byte| !byte.is_ascii_uppercase())
    );

    let first_pem = read_key(&dir);
    assert!(first_pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let key_file = key_path(&dir);
        let dir_mode = std::fs::metadata(&dir)
            .expect("identity dir metadata")
            .permissions()
            .mode()
            & 0o777;
        let file_mode = std::fs::metadata(&key_file)
            .expect("key file metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dir_mode, 0o700);
        assert_eq!(file_mode, 0o600);
    }

    let second = Identity::load_or_create(&dir).expect("reload identity");
    assert!(!second.created());
    assert_eq!(second.node_id(), first.node_id());
    assert_eq!(read_key(&dir), first_pem);
    assert_eq!(
        std::fs::read_dir(&dir).expect("list identity dir").count(),
        1
    );
}

#[test]
fn existing_key_file_is_loaded_instead_of_generating_a_new_identity() {
    let temp = tempfile::tempdir().expect("temp directory");
    let first_dir = temp.path().join("identity-a");
    let first = Identity::load_or_create(&first_dir).expect("create identity");

    let restored_dir = temp.path().join("identity-b");
    std::fs::create_dir(&restored_dir).expect("create restored dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&restored_dir, std::fs::Permissions::from_mode(0o700))
            .expect("restrict restored dir");
    }
    std::fs::write(key_path(&restored_dir), read_key(&first_dir)).expect("copy key file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(
            key_path(&restored_dir),
            std::fs::Permissions::from_mode(0o600),
        )
        .expect("restrict copied key file");
    }

    let restored = Identity::load_or_create(&restored_dir).expect("load copied persisted identity");
    assert!(!restored.created());
    assert_eq!(restored.node_id(), first.node_id());
    assert_eq!(
        restored.keypair().fingerprint(),
        first.keypair().fingerprint()
    );
}

#[test]
fn corrupt_identity_file_is_rejected_without_replacement() {
    let temp = tempfile::tempdir().expect("temp directory");
    let dir = temp.path().join("identity");
    let first = Identity::load_or_create(&dir).expect("create identity");
    let node_id = first.node_id().to_owned();

    let corrupt = b"-----BEGIN OPENSSH PRIVATE KEY-----\nnot-a-valid-key\n-----END OPENSSH PRIVATE KEY-----\n";
    std::fs::write(key_path(&dir), corrupt).expect("corrupt key file");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(key_path(&dir), std::fs::Permissions::from_mode(0o600))
            .expect("restore key permissions");
    }

    let error = Identity::load_or_create(&dir).expect_err("corrupt key must be rejected");
    assert!(matches!(error, IdentityError::Key(_)));
    assert_eq!(std::fs::read(key_path(&dir)).expect("read key"), corrupt);
    assert_eq!(
        std::fs::read_dir(&dir).expect("list identity dir").count(),
        1
    );
    let second_error = Identity::load_or_create(&dir).expect_err("still rejected");
    assert!(matches!(second_error, IdentityError::Key(_)));
    assert_ne!(node_id.len(), 0);
}

/// Throwaway ECDSA test fixture only; not used by any environment.
const ECDSA_TEST_FIXTURE: &str = "\
-----BEGIN OPENSSH PRIVATE KEY-----\n\
b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAaAAAABNlY2RzYS\n\
1zaGEyLW5pc3RwMjU2AAAACG5pc3RwMjU2AAAAQQTDNGYuaLSKvipjRg4ag/GWhsZiuw1y\n\
KmauuzpDDOyQk40P7WfKB2gu0Bz2PFJBFT3HsRbHoXd0BOz4djnOq9r7AAAAsE5NUzNOTV\n\
MzAAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBMM0Zi5otIq+KmNG\n\
DhqD8ZaGxmK7DXIqZq67OkMM7JCTjQ/tZ8oHaC7QHPY8UkEVPcexFsehd3QE7Ph2Oc6r2v\n\
sAAAAgWm42J2j5MXnCsAFTJ5eJLSWStypupbKxuLSEJFcfl3wAAAAYY2FiMDA1IHRlc3Qg\n\
Zml4dHVyZSBvbmx5\n\
-----END OPENSSH PRIVATE KEY-----\n";

#[test]
fn non_ed25519_key_file_is_rejected() {
    let temp = tempfile::tempdir().expect("temp directory");
    let dir = temp.path().join("identity");

    std::fs::create_dir(&dir).expect("create identity dir");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
            .expect("restrict identity dir");
    }
    std::fs::write(key_path(&dir), ECDSA_TEST_FIXTURE).expect("write non-ed25519 key");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(key_path(&dir), std::fs::Permissions::from_mode(0o600))
            .expect("restrict key file");
    }

    let error = Identity::load_or_create(&dir).expect_err("non-ed25519 key must be rejected");
    assert!(matches!(
        error,
        IdentityError::Key(nexcab_transport::TransportError::UnsupportedKeyAlgorithm)
    ));
    assert_eq!(
        std::fs::read_to_string(key_path(&dir)).expect("read key"),
        ECDSA_TEST_FIXTURE
    );
}

#[cfg(unix)]
#[test]
fn insecure_key_file_and_identity_directory_permissions_are_rejected() {
    use std::os::unix::fs::PermissionsExt;

    use nexcab_platform::HomeError;

    let temp = tempfile::tempdir().expect("temp directory");
    let dir = temp.path().join("identity");
    let identity = Identity::load_or_create(&dir).expect("create identity");
    let expected_node_id = identity.node_id().to_owned();

    std::fs::set_permissions(key_path(&dir), std::fs::Permissions::from_mode(0o644))
        .expect("widen key permissions");
    let error = Identity::load_or_create(&dir).expect_err("group readable key must be rejected");
    assert!(matches!(error, IdentityError::InsecurePermissions(path) if path == key_path(&dir)));

    std::fs::set_permissions(key_path(&dir), std::fs::Permissions::from_mode(0o600))
        .expect("restore key permissions");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755))
        .expect("widen identity directory permissions");
    let error = Identity::load_or_create(&dir).expect_err("group accessible dir must be rejected");
    assert!(matches!(
        error,
        IdentityError::Directory(HomeError::InsecureDirectory(path)) if path == dir
    ));

    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .expect("restore identity directory permissions");
    let loaded = Identity::load_or_create(&dir).expect("load after restoring permissions");
    assert_eq!(loaded.node_id(), expected_node_id);
}

#[cfg(unix)]
#[test]
fn symlinked_key_path_is_rejected_without_following_it() {
    use std::os::unix::fs::symlink;

    let temp = tempfile::tempdir().expect("temp directory");
    let dir = temp.path().join("identity");
    let identity = Identity::load_or_create(&dir).expect("create identity");
    let target = temp.path().join("moved-key");
    std::fs::rename(key_path(&dir), &target).expect("move key away");
    symlink(&target, key_path(&dir)).expect("symlink key path");

    let error = Identity::load_or_create(&dir).expect_err("symlinked key must be rejected");
    assert!(matches!(error, IdentityError::NotAFile(path) if path == key_path(&dir)));
    assert_eq!(identity.node_id().len(), 64);
}

#[test]
fn concurrent_initialization_converges_on_one_identity() {
    let temp = tempfile::tempdir().expect("temp directory");
    let dir = temp.path().join("identity");
    let results: Vec<_> = std::thread::scope(|scope| {
        let first = scope.spawn(|| Identity::load_or_create(&dir));
        let second = scope.spawn(|| Identity::load_or_create(&dir));
        vec![first.join(), second.join()]
    })
    .into_iter()
    .map(|joined| {
        joined
            .expect("thread join")
            .expect("identity initialization")
    })
    .collect();

    assert_eq!(results[0].node_id(), results[1].node_id());
    let created_count = results.iter().filter(|identity| identity.created()).count();
    assert_eq!(created_count, 1);
    assert_eq!(
        std::fs::read_dir(&dir).expect("list identity dir").count(),
        1
    );
}

#[cfg(unix)]
#[test]
fn unwritable_identity_directory_fails_without_leaving_partial_files() {
    use std::os::unix::fs::PermissionsExt;

    let temp = tempfile::tempdir().expect("temp directory");
    let dir = temp.path().join("identity");
    std::fs::create_dir(&dir).expect("create identity dir");
    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o500))
        .expect("make identity dir read-only");

    let error = Identity::load_or_create(&dir).expect_err("read-only dir must fail");
    assert!(matches!(error, IdentityError::Io(_)));
    assert_eq!(
        std::fs::read_dir(&dir).expect("list identity dir").count(),
        0
    );

    std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))
        .expect("restore identity dir permissions");
    let created = Identity::load_or_create(&dir).expect("create after restoring write access");
    assert!(created.created());
    assert_eq!(
        std::fs::read_dir(&dir).expect("list identity dir").count(),
        1
    );
}

#[test]
fn debug_output_never_exposes_private_key_material() {
    let temp = tempfile::tempdir().expect("temp directory");
    let dir = temp.path().join("identity");
    let identity = Identity::load_or_create(&dir).expect("create identity");
    let pem = read_key(&dir);
    let body_line = pem
        .lines()
        .find(|line| !line.starts_with("-----") && !line.is_empty())
        .expect("pem body line");

    let identity_debug = format!("{identity:?}");
    assert!(identity_debug.contains(identity.node_id()));
    assert!(!identity_debug.contains("PRIVATE KEY"));
    assert!(!identity_debug.contains(body_line));

    let keypair_debug = format!("{:?}", identity.keypair());
    assert!(!keypair_debug.contains("PRIVATE KEY"));
    assert!(!keypair_debug.contains(body_line));

    let generated = NodeKeypair::generate().expect("generate keypair");
    let generated_debug = format!("{generated:?}");
    assert!(!generated_debug.contains("PRIVATE KEY"));
}
