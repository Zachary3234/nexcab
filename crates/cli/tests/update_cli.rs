#![cfg(target_os = "linux")]

use std::ffi::{OsStr, OsString};
use std::fs;
use std::os::unix::ffi::{OsStrExt, OsStringExt};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard};

const CLI: &str = env!("CARGO_BIN_EXE_nexcab");
const ENTRY: &str = "bin/nexcabd";
const FIXTURE: &str = r#"#!/bin/sh
[ "$1" = "--upgrade-worker" ] || exit 91
shift
if [ "$1" = "--status" ] && [ "$2" = "--json" ]; then
    printf '{"status":"fixture"}\n'
else
    printf '%s\0' "$PWD" "$@"
fi
printf 'fixture stderr\n' >&2
exit "${FIXTURE_EXIT:-0}"
"#;

static TEST_PROCESS: Mutex<()> = Mutex::new(());

fn sandbox() -> (MutexGuard<'static, ()>, tempfile::TempDir) {
    // A concurrent fork can briefly inherit an open fixture for writing,
    // causing ETXTBSY when another test tries to execute the same file.
    let guard = TEST_PROCESS
        .lock()
        .unwrap_or_else(|error| error.into_inner());
    (guard, tempfile::tempdir().unwrap())
}

fn script(path: &Path, content: &str) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn copy_cli(root: &Path) -> PathBuf {
    let bin = root.join("bin");
    fs::create_dir_all(&bin).unwrap();
    let exe = bin.join("nexcab");
    fs::copy(CLI, &exe).unwrap();
    exe
}

fn package(root: &Path) -> PathBuf {
    let exe = copy_cli(root);
    use sha2::{Digest, Sha256};
    script(&root.join(ENTRY), FIXTURE);
    let mut files = Vec::new();
    let mut sums = String::new();
    for name in ["bin/nexcab", ENTRY] {
        let data = fs::read(root.join(name)).unwrap();
        let digest = hex::encode(Sha256::digest(&data));
        files.push(serde_json::json!({"path": name, "sha256": digest, "size": data.len()}));
        sums.push_str(&format!("{digest}  {name}\n"));
    }
    let manifest = serde_json::json!({"product": "nexcab", "platform": "linux", "arch":std::env::consts::ARCH, "files":files}).to_string();
    let digest = hex::encode(Sha256::digest(manifest.as_bytes()));
    sums.push_str(&format!("{digest}  manifest.json\n"));
    fs::write(root.join("manifest.json"), manifest).unwrap();
    fs::write(root.join("SHA256SUMS"), sums).unwrap();
    exe
}

fn cli(exe: &Path, cwd: &Path) -> Command {
    let mut command = Command::new(exe);
    command.env_clear().current_dir(cwd);
    command
}

fn assert_rejected(output: Output) {
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("verified, extracted target package"),
        "{stderr}"
    );
    assert!(!stderr.contains("fixture stderr"), "{stderr}");
}

#[test]
fn help_and_missing_operation_need_no_home_or_package() {
    let (_guard, tmp) = sandbox();
    let exe = Path::new(CLI);
    let root_help = cli(exe, tmp.path()).arg("--help").output().unwrap();
    assert_eq!(root_help.status.code(), Some(0));
    assert!(root_help.stderr.is_empty());
    let text = String::from_utf8(root_help.stdout).unwrap();
    assert!(text.contains("offline upgrade"));
    assert!(text.contains("extracted target package"));
    assert!(!text.contains("maintenance"));
    let unknown = cli(exe, tmp.path()).arg("maintenance").output().unwrap();
    assert_eq!(unknown.status.code(), Some(2));
    assert!(unknown.stdout.is_empty());

    let mut help_output = Vec::new();
    for flag in ["--help", "-h"] {
        let help = cli(exe, tmp.path())
            .args(["update", flag])
            .output()
            .unwrap();
        assert_eq!(help.status.code(), Some(0));
        assert!(help.stderr.is_empty());
        let text = String::from_utf8(help.stdout).unwrap();
        assert!(text.contains("verified, extracted target package"));
        assert!(!text.contains("--restore-backup"), "{text}");
        for option in [
            "--archive",
            "--expected-sha256",
            "--check",
            "--download <X.Y.Z>",
            "--status",
            "--recover",
            "--restore <DIR>",
            "--restore-prefix <NEW_DIR> --restore-home <NEW_DIR>",
        ] {
            assert!(text.contains(option), "{text}");
        }
        help_output.push(text);
    }
    assert_eq!(help_output[0], help_output[1]);
    assert_eq!(fs::read_dir(tmp.path()).unwrap().count(), 0);

    let pkg_exe = package(&tmp.path().join("target"));
    let missing = cli(&pkg_exe, tmp.path()).arg("update").output().unwrap();
    assert_eq!(missing.status.code(), Some(1));
    assert!(missing.stdout.is_empty());
    assert_eq!(
        String::from_utf8(missing.stderr).unwrap(),
        "nexcab update: specify an operation\nRun 'nexcab update --help' for usage.\n"
    );
}

#[test]
fn installation_can_fetch_but_cannot_replace_itself() {
    let (_guard, tmp) = sandbox();
    let installed = package(tmp.path());
    fs::write(tmp.path().join(".nexcab-install.env"), "installed").unwrap();
    fs::remove_file(tmp.path().join("SHA256SUMS")).unwrap();
    let run = |args: &[&str]| {
        cli(&installed, tmp.path())
            .arg("update")
            .args(args)
            .output()
            .unwrap()
    };
    assert!(run(&["--check", "--json"]).status.success());
    let args = ["--download", "0.2.0", "--expected-sha256", &"a".repeat(64)];
    assert!(run(&args).status.success());
    assert_rejected(run(&["--archive", "package"]));
    assert_rejected(run(&["--recover"]));
    fs::write(tmp.path().join(ENTRY), "stale program").unwrap();
    assert_rejected(run(&["--check"]));
}

#[test]
fn installed_and_incomplete_copies_never_search_elsewhere() {
    let (_guard, tmp) = sandbox();
    let cwd = tmp.path().join("unrelated package");
    package(&cwd);
    let installed_dir = tmp.path().join("installed");
    let installed = package(&installed_dir);
    fs::write(installed_dir.join(".nexcab-install.env"), "installed").unwrap();
    let incomplete = copy_cli(&tmp.path().join("incomplete"));

    for exe in [&installed, &incomplete] {
        let output = cli(exe, &cwd)
            .env("PATH", &cwd)
            .args(["update", "--package-dir"])
            .arg(&cwd)
            .args(["--status", "--json"])
            .output()
            .unwrap();
        assert_rejected(output);
    }
    let output = cli(Path::new(CLI), &cwd)
        .args(["update", "--status", "--json"])
        .output()
        .unwrap();
    assert_rejected(output);
}

#[test]
fn symlinked_or_modified_worker_and_package_metadata_are_refused() {
    let (_guard, tmp) = sandbox();
    let root = tmp.path().join("target");
    let exe = package(&root);
    let pass_through = |path: &Path| {
        cli(path, tmp.path())
            .args(["update", "--status", "--json"])
            .output()
            .unwrap()
    };

    for linked in [ENTRY, "SHA256SUMS", "manifest.json"] {
        let path = root.join(linked);
        let saved = tmp.path().join("redirect target");
        fs::rename(&path, &saved).unwrap();
        symlink(&saved, &path).unwrap();
        assert_rejected(pass_through(&exe));
        fs::remove_file(&path).unwrap();
        fs::rename(&saved, &path).unwrap();
        let original = fs::read(&path).unwrap();
        fs::write(&path, b"modified").unwrap();
        assert_rejected(pass_through(&exe));
        fs::write(&path, original).unwrap();
    }
}

#[test]
fn forwards_native_arguments_and_keeps_caller_directory() {
    let (_guard, tmp) = sandbox();
    let exe = package(&tmp.path().join("target package $"));
    let cwd = tmp.path().join("working directory");
    fs::create_dir(&cwd).unwrap();
    fs::create_dir(cwd.join("bin")).unwrap();
    script(&cwd.join(ENTRY), "#!/bin/sh\nexit 99\n");
    let args = [
        "--archive".into(),
        "../relative archive.tar.gz".into(),
        "--expected-sha256".into(),
        "d".repeat(64).into(),
        "--prefix".into(),
        "install prefix $(exit 99)".into(),
        "--home".into(),
        OsString::from_vec(b"data home \xff".to_vec()),
        "--backup-dir".into(),
        "backup with \"quotes\"".into(),
        "--no-service".into(),
        "--dry-run".into(),
        "--json".into(),
        OsString::new(),
    ];
    let output = cli(&exe, &cwd).arg("update").args(&args).output().unwrap();
    assert_eq!(output.status.code(), Some(0), "{output:?}");
    assert_eq!(output.stderr, b"fixture stderr\n");
    let expected: Vec<_> = std::iter::once(cwd.as_os_str())
        .chain(args.iter().map(OsString::as_os_str))
        .flat_map(|arg: &OsStr| arg.as_bytes().iter().copied().chain([0]))
        .collect();
    assert_eq!(output.stdout, expected);
}

#[test]
fn preserves_status_json_stderr_and_exit_codes() {
    let (_guard, tmp) = sandbox();
    let exe = package(&tmp.path().join("target package"));
    for code in 0..=4 {
        let output = cli(&exe, tmp.path())
            .args(["update", "--status", "--json"])
            .env("NEXCAB_COLOR", "always")
            .env_remove("NO_COLOR")
            .env("TERM", "xterm")
            .env("FIXTURE_EXIT", code.to_string())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(code), "{output:?}");
        assert_eq!(output.stdout, b"{\"status\":\"fixture\"}\n");
        assert_eq!(output.stderr, b"fixture stderr\n");
    }
}
