use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use serde_json::{Value, json};
use tempfile::tempdir;

const STEPS: [&str; 8] = [
    "preflight",
    "stopped",
    "backed-up",
    "prepared",
    "migrated",
    "switched",
    "verified",
    "completed",
];

fn daemon(root: &Path) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_nexcabd"));
    command
        .env("NEXCAB_HOME", root.join("nexcab-home"))
        .env("HOME", root.join("home"))
        .env("USERPROFILE", root.join("userprofile"))
        .env("LOCALAPPDATA", root.join("localappdata"))
        .env("XDG_CONFIG_HOME", root.join("config"))
        .env("XDG_RUNTIME_DIR", root.join("runtime"))
        .stdin(Stdio::null());
    command
}

fn assert_exit(output: &Output, expected: i32) {
    assert_eq!(output.status.code(), Some(expected), "{output:?}");
}

#[test]
fn maintenance_flags_are_private_and_malformed_requests_leave_no_home() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let help = daemon(root).arg("--help").output().unwrap();
    assert_exit(&help, 0);
    let help = String::from_utf8(help.stdout).unwrap();
    for hidden in [
        "maintenance",
        "--upgrade-worker",
        "--check-upgrade-ledger",
        "--extract-package",
    ] {
        assert!(!help.contains(hidden), "{help}");
    }
    for (args, code) in [
        (&["maintenance", "probe"][..], 2),
        (&["--upgrade-worker"][..], 1),
        (&["--upgrade-worker", "probe"][..], 1),
        (&["--upgrade-worker", "--prefix"][..], 2),
        (&["--upgrade-worker", "--status", "--recover"][..], 2),
        (&["--check-upgrade-ledger"][..], 2),
        (&["--check-upgrade-ledger", "missing"][..], 2),
        (
            &["--check-upgrade-ledger", "missing", "prefix", "extra"][..],
            2,
        ),
        (&["--extract-package"][..], 2),
        (&["--extract-package", "missing", "bad-digest"][..], 2),
        (
            &[
                "--extract-package",
                "missing",
                "bad-digest",
                "target",
                "extra",
            ][..],
            2,
        ),
    ] {
        let output = daemon(root).args(args).output().unwrap();
        assert_exit(&output, code);
        assert!(output.stdout.is_empty(), "{output:?}");
    }
    let json_error = daemon(root)
        .args([
            "--upgrade-worker",
            "--status",
            "--archive",
            "fixture-data",
            "--json",
        ])
        .output()
        .unwrap();
    assert_exit(&json_error, 2);
    assert!(json_error.stderr.is_empty());
    let report: Value = serde_json::from_slice(&json_error.stdout).unwrap();
    assert_eq!(report["exit_class"], 2);
    assert_eq!(report["tool"], "nexcab update");
    assert!(!String::from_utf8_lossy(&json_error.stdout).contains("fixture-data"));
    let old_restore = daemon(root)
        .args([
            "--upgrade-worker",
            "--restore-backup",
            "fixture-data",
            "--restore-prefix",
            "unused-prefix",
            "--restore-home",
            "unused-home",
            "--json",
        ])
        .output()
        .unwrap();
    assert_exit(&old_restore, 1);
    assert!(old_restore.stderr.is_empty());
    let report: Value = serde_json::from_slice(&old_restore.stdout).unwrap();
    assert_eq!(report["tool"], "nexcab update");
    assert_eq!(report["message"], "unknown argument: --restore-backup");
    assert!(!String::from_utf8_lossy(&old_restore.stdout).contains("fixture-data"));
    assert_eq!(fs::read_dir(root).unwrap().count(), 0);
}

fn state_file(prefix: &Path) -> PathBuf {
    let directory = if cfg!(windows) {
        let mut name = prefix.as_os_str().to_owned();
        name.push(".nexcab-upgrade-state");
        PathBuf::from(name)
    } else {
        prefix.join("lib").join("nexcab-upgrade-state")
    };
    directory.join(".upgrade-state.json")
}

fn check_ledger(root: &Path, ledger: &Path, prefix: &Path, code: i32) {
    let output = daemon(root)
        .arg("--check-upgrade-ledger")
        .arg(ledger)
        .arg(prefix)
        .output()
        .unwrap();
    assert_exit(&output, code);
    assert!(output.stdout.is_empty(), "{output:?}");
    assert!(output.stderr.is_empty(), "{output:?}");
}

#[test]
fn ledger_gate_requires_complete_evidence_at_the_exact_prefix() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let prefix = root.join("example prefix");
    let recorded_home = root.join("recorded home");
    let state = state_file(&prefix);
    fs::create_dir_all(state.parent().unwrap()).unwrap();
    check_ledger(root, &state, &prefix, 2);
    assert!(!state.exists());

    let mut completed = json!({
        "tool": "nexcab update",
        "opid": "maintenance-fixture",
        "phase": "completed",
        "prefix": prefix,
        "home": recorded_home,
        "steps": {},
        "artifacts": {},
        "source": {},
        "target": {},
    });
    for step in STEPS {
        completed["steps"][step] = json!({
            "intent_at": "2026-12-29T00:00:00Z",
            "result_at": "2026-12-29T00:00:01Z",
            "outcome": if step == "migrated" { "skipped" } else { "ok" },
        });
    }
    let expect_bytes = |bytes: &[u8], code| {
        fs::write(&state, bytes).unwrap();
        check_ledger(root, &state, &prefix, code);
        assert_eq!(fs::read(&state).unwrap(), bytes);
        assert!(
            !recorded_home.exists(),
            "the gate does not initialize a home"
        );
    };
    let saved = serde_json::to_vec(&completed).unwrap();
    expect_bytes(&saved, 0);
    let mut migrated = completed.clone();
    migrated["steps"]["migrated"]["outcome"] = json!("ok");
    expect_bytes(&serde_json::to_vec(&migrated).unwrap(), 0);

    for step in STEPS {
        let mut missing = completed.clone();
        missing["steps"].as_object_mut().unwrap().remove(step);
        expect_bytes(&serde_json::to_vec(&missing).unwrap(), 2);
    }
    for (field, value) in [
        ("intent_at", json!(null)),
        ("result_at", json!("")),
        ("outcome", json!("failed")),
        ("outcome", json!("skipped")),
    ] {
        let mut incomplete = completed.clone();
        incomplete["steps"]["verified"][field] = value;
        expect_bytes(&serde_json::to_vec(&incomplete).unwrap(), 2);
    }
    for (field, value) in [
        ("prefix", json!(root.join("other prefix"))),
        ("phase", json!("in-progress")),
        ("tool", json!("unrecognized")),
        ("tool", json!("upgrade.js")),
        ("home", json!("relative-home")),
    ] {
        let mut invalid = completed.clone();
        invalid[field] = value;
        expect_bytes(&serde_json::to_vec(&invalid).unwrap(), 2);
    }

    expect_bytes(b"{", 2);
    expect_bytes(b"\xff", 2);
    let mut bom = vec![0xef, 0xbb, 0xbf];
    bom.extend_from_slice(&saved);
    expect_bytes(&bom, 2);

    expect_bytes(&saved, 0);
    check_ledger(root, &state, &root.join("other prefix"), 2);
    assert_eq!(fs::read(&state).unwrap(), saved);
    let elsewhere = root.join("other-ledger.json");
    fs::write(&elsewhere, &saved).unwrap();
    check_ledger(root, &elsewhere, &prefix, 2);
    assert_eq!(fs::read(&elsewhere).unwrap(), saved);

    fs::remove_file(&state).unwrap();
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(&elsewhere, &state).unwrap();
        check_ledger(root, &state, &prefix, 2);
        assert!(
            fs::symlink_metadata(&state)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        assert_eq!(fs::read(&elsewhere).unwrap(), saved);
        fs::remove_file(&state).unwrap();
    }
    fs::create_dir(&state).unwrap();
    check_ledger(root, &state, &prefix, 2);
    assert_eq!(fs::read_dir(&state).unwrap().count(), 0);
    assert!(!recorded_home.exists());
}

#[test]
fn private_extract_rejects_before_creating_an_unverified_target() {
    let temp = tempdir().unwrap();
    let root = temp.path();
    let source = root.join("untrusted archive");
    let target = root.join("destination");
    let contents = b"fixture-data";
    fs::write(&source, contents).unwrap();
    for digest in ["invalid".to_owned(), "0".repeat(64)] {
        let output = daemon(root)
            .arg("--extract-package")
            .arg(&source)
            .arg(digest)
            .arg(&target)
            .output()
            .unwrap();
        assert_exit(&output, 2);
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            stderr.starts_with("package verification failed: "),
            "{stderr}"
        );
        assert!(!stderr.contains("fixture-data"), "{stderr}");
        assert_eq!(fs::read(&source).unwrap(), contents);
        assert!(!target.exists());
    }
    assert_eq!(fs::read_dir(root).unwrap().count(), 1);
}
