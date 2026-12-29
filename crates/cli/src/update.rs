use std::ffi::OsString;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};

use serde_json::Value;
use sha2::{Digest, Sha256};

#[cfg(unix)]
const PACKAGE_FILES: (&str, &str) = ("nexcab", "nexcabd");
#[cfg(windows)]
const PACKAGE_FILES: (&str, &str) = ("nexcab.exe", "nexcabd.exe");

const PACKAGE_GUIDANCE: &str = "For a standalone installation, use bin/nexcab (bin/nexcab.exe on Windows) from the verified, extracted target package. For a package-managed installation, use its original package manager. If unsure, check the installation source before continuing.";
const HELP: &str = "\
Usage: nexcab update --archive <FILE> --expected-sha256 <SHA256>
                     [--prefix <DIR>] [--home <DIR>] [--backup-dir <DIR>]
                     [--service|--no-service] [--dry-run] [--json]
       nexcab update --status [--prefix <DIR>] [--home <DIR>] [--json]
       nexcab update --recover [--prefix <DIR>] [--home <DIR>] [--json]
       nexcab update --restore-backup <DIR> [--prefix <DIR>] [--home <DIR>]
                     --restore-prefix <NEW_DIR> --restore-home <NEW_DIR> [--json]
       nexcab update --help

Offline upgrade, status, recovery, and isolated backup restore.
Before running the target package, verify its archive using a SHA-256 digest
from an independent trusted source, then extract it into a directory you control.

Exit codes: 0 success, 1 usage or internal error, 2 preflight rejection,
            3 blocked before switching, 4 manual recovery required.
";

pub(crate) fn run(args: &[OsString]) -> ExitCode {
    match args {
        [] => {
            eprintln!("nexcab update: specify an operation. See nexcab update --help.");
            eprintln!("{PACKAGE_GUIDANCE}");
            return ExitCode::from(1);
        }
        [arg] if arg == "--help" || arg == "-h" => {
            println!("{HELP}\n{PACKAGE_GUIDANCE}");
            return ExitCode::SUCCESS;
        }
        _ => {}
    }

    let entry = match std::env::current_exe().and_then(package_entry) {
        Ok(entry) => entry,
        Err(error) => {
            eprintln!("nexcab update: {error}");
            eprintln!("{PACKAGE_GUIDANCE}");
            return ExitCode::from(2);
        }
    };
    let error = launch(&entry, args);
    eprintln!("nexcab update: {}: {error}", entry.display());
    ExitCode::from(1)
}

fn package_entry(exe: PathBuf) -> io::Result<PathBuf> {
    let (cli, daemon) = PACKAGE_FILES;
    let bin = exe.parent().filter(|bin| {
        exe.is_absolute()
            && exe.file_name().is_some_and(|name| name == cli)
            && bin.file_name().is_some_and(|name| name == "bin")
    });
    let Some((bin, root)) = bin.and_then(|bin| bin.parent().map(|root| (bin, root))) else {
        return Err(io::Error::other(format!("expected a package bin/{cli}")));
    };

    let ancestors: Vec<_> = bin.ancestors().collect();
    for dir in ancestors.into_iter().rev() {
        require_plain(dir, true)?;
    }

    let install_record = root.join(".nexcab-install.env");
    match fs::symlink_metadata(&install_record) {
        Ok(_) => return Err(io::Error::other("this is an installed copy of NexCab")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    let worker = bin.join(daemon);
    let manifest = root.join("manifest.json");
    let sums = root.join("SHA256SUMS");
    for path in [&exe, &worker, &manifest, &sums] {
        require_plain(path, false)?;
    }
    // The user verifies the target archive independently. These checks bind
    // the hand-off to that extracted pair, even when the working directory
    // contains another installation or files have been mixed between builds.
    let sums = fs::read_to_string(sums)?;
    let data = fs::read(manifest)?;
    check_sum(&sums, "manifest.json", &data)?;
    let pkg: Value = serde_json::from_slice(&data)?;
    let files = pkg["files"]
        .as_array()
        .ok_or_else(|| io::Error::other("missing package file list"))?;
    if pkg["product"] != "nexcab"
        || pkg["platform"] != std::env::consts::OS
        || pkg["arch"] != std::env::consts::ARCH
    {
        return Err(io::Error::other(
            "the target package does not match this platform",
        ));
    }
    for (name, path) in [(cli, &exe), (daemon, &worker)] {
        let name = format!("bin/{name}");
        let data = fs::read(path)?;
        let digest = check_sum(&sums, &name, &data)?;
        let mut entries = files.iter().filter(|file| file["path"] == name);
        let item = entries
            .next()
            .ok_or_else(|| io::Error::other(format!("missing package entry {name}")))?;
        if entries.next().is_some() || item["sha256"] != digest || item["size"] != data.len() as u64
        {
            return Err(io::Error::other(format!("invalid package entry {name}")));
        }
    }
    Ok(worker)
}

fn check_sum(sums: &str, path: &str, data: &[u8]) -> io::Result<String> {
    let hash = hex::encode(Sha256::digest(data));
    let mut matches = sums
        .lines()
        .filter_map(|line| line.split_once("  "))
        .filter(|(_, name)| *name == path);
    if matches.next().map(|(digest, _)| digest) != Some(hash.as_str()) || matches.next().is_some() {
        return Err(io::Error::other(format!(
            "missing or inconsistent checksum for {path}"
        )));
    }
    Ok(hash)
}

fn require_plain(path: &Path, directory: bool) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)
        .map_err(|error| io::Error::new(error.kind(), format!("{}: {error}", path.display())))?;
    let linked = meta.is_symlink();
    #[cfg(windows)]
    let linked = {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

        linked || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
    };
    let expected = if directory { "directory" } else { "file" };
    if linked || (directory && !meta.is_dir()) || (!directory && !meta.is_file()) {
        return Err(io::Error::other(format!(
            "{} must be a plain {expected} without links",
            path.display()
        )));
    }
    Ok(())
}

fn launch(entry: &Path, args: &[OsString]) -> io::Error {
    let mut command = Command::new(entry);
    command.arg("--upgrade-worker").args(args);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.exec()
    }
    #[cfg(windows)]
    match command.status() {
        Ok(status) => std::process::exit(status.code().unwrap_or(1)),
        Err(error) => error,
    }
}
