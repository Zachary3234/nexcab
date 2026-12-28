use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=NEXCAB_RELEASE_CHANNEL");
    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let workspace_root = manifest_dir
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf();
    rerun_on_git_changes(&workspace_root);

    let cargo_version = env::var("CARGO_PKG_VERSION").expect("cargo version");
    let channel = env::var("NEXCAB_RELEASE_CHANNEL").unwrap_or_else(|_| "dev".to_owned());
    let (sha, dirty) = git_state(&workspace_root);
    let display =
        derive_display(&cargo_version, &channel, sha.as_deref(), dirty).unwrap_or_else(|message| {
            eprintln!("nexcab build version error: {message}");
            std::process::exit(1);
        });
    println!("cargo:rustc-env=NEXCAB_SOFTWARE_VERSION={display}");
    println!("cargo:rustc-env=NEXCAB_RELEASE_CHANNEL_RESOLVED={channel}");
}

fn rerun_on_git_changes(workspace_root: &Path) {
    let git = workspace_root.join(".git");
    if git.exists() {
        println!("cargo:rerun-if-changed={}", git.display());
    }
    for name in ["HEAD", "index"] {
        if let Some(path) = git_path(workspace_root, name) {
            println!("cargo:rerun-if-changed={}", path.display());
        }
    }
}

fn git_path(workspace_root: &Path, name: &str) -> Option<PathBuf> {
    let output = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .args(["rev-parse", "--git-path", name])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let path = String::from_utf8(output.stdout).ok()?;
    let path = PathBuf::from(path.trim());
    Some(if path.is_absolute() {
        path
    } else {
        workspace_root.join(path)
    })
}

fn git_state(workspace_root: &Path) -> (Option<String>, bool) {
    let head = Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .args(["rev-parse", "--verify", "HEAD"])
        .output();
    let sha = match head {
        Ok(output) if output.status.success() => {
            let text = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            if text.len() >= 12 && text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                Some(text[..12].to_ascii_lowercase())
            } else {
                None
            }
        }
        _ => None,
    };
    let dirty = match Command::new("git")
        .arg("-C")
        .arg(workspace_root)
        .args(["status", "--porcelain", "--untracked-files=normal"])
        .output()
    {
        Ok(output) if output.status.success() => !output.stdout.is_empty(),
        // A readable HEAD whose worktree status cannot be queried is not
        // treated as clean for candidate/release builds.
        _ => sha.is_some(),
    };
    (sha, dirty)
}

fn derive_display(
    cargo_version: &str,
    channel: &str,
    sha: Option<&str>,
    dirty: bool,
) -> Result<String, String> {
    match channel {
        "dev" => {
            let sha = sha.unwrap_or("unknown");
            let suffix = if dirty { ".dirty" } else { "" };
            Ok(format!("{cargo_version}+dev.{sha}{suffix}"))
        }
        "candidate" => {
            if !is_candidate_version(cargo_version) {
                return Err(format!(
                    "candidate channel requires an X.Y.Z-rc.N product version, found {cargo_version}"
                ));
            }
            require_clean_source(sha, dirty, "candidate")?;
            Ok(cargo_version.to_owned())
        }
        "release" => {
            if !is_release_version(cargo_version) {
                return Err(format!(
                    "release channel requires a pure X.Y.Z product version, found {cargo_version}"
                ));
            }
            require_clean_source(sha, dirty, "release")?;
            Ok(cargo_version.to_owned())
        }
        other => Err(format!(
            "unsupported NEXCAB_RELEASE_CHANNEL {other:?}; expected dev, candidate, or release"
        )),
    }
}

fn require_clean_source(sha: Option<&str>, dirty: bool, channel: &str) -> Result<(), String> {
    if sha.is_none() {
        return Err(format!(
            "{channel} channel requires a Git source commit; no usable git HEAD was found"
        ));
    }
    if dirty {
        return Err(format!(
            "{channel} channel requires a clean Git work tree; commit or discard pending changes"
        ));
    }
    Ok(())
}

fn is_candidate_version(version: &str) -> bool {
    let Some((core, rc)) = version.split_once("-rc.") else {
        return false;
    };
    is_release_version(core)
        && !rc.is_empty()
        && rc.bytes().all(|byte| byte.is_ascii_digit())
        && (rc == "0" || !rc.starts_with('0'))
}

fn is_release_version(version: &str) -> bool {
    let mut parts = version.split('.');
    let (Some(major), Some(minor), Some(patch), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    [major, minor, patch].into_iter().all(|part| {
        !part.is_empty()
            && part.bytes().all(|byte| byte.is_ascii_digit())
            && (part == "0" || !part.starts_with('0'))
    })
}
