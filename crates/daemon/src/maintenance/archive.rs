//! Verify the trusted archive and all package metadata before creating an extraction tree.

use super::{
    Package, Result,
    files::{create_private, is_digest, new_file, plain_file, safe_relative, sha256},
    rejected,
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{self, BufRead, BufReader, Read},
    path::Path,
    time::{Duration, Instant},
};

#[cfg(unix)]
mod tarball;
#[cfg(any(windows, test))]
mod zip;

#[cfg(test)]
pub(super) mod tests;

const SHARED: &[(&str, u32)] = &[
    ("DEPENDENCIES.md", 0o644),
    ("LICENSE", 0o644),
    ("README.md", 0o644),
    ("SHA256SUMS", 0o644),
    ("manifest.json", 0o644),
];

#[cfg(unix)]
const LINUX: Format = Format {
    platform: "linux",
    files: &[
        ("bin/nexcab", 0o755),
        ("bin/nexcabd", 0o755),
        ("common.sh", 0o755),
        ("diagnose.sh", 0o755),
        ("install.sh", 0o755),
        ("nexcab-service.sh", 0o755),
        ("uninstall.sh", 0o755),
    ],
    read: tarball::read,
};

#[cfg(any(windows, test))]
const WINDOWS: Format = Format {
    platform: "windows",
    files: &[
        ("bin/nexcab.exe", 0o755),
        ("bin/nexcabd.exe", 0o755),
        ("NexCabService.cs", 0o644),
        ("common.ps1", 0o755),
        ("diagnose.ps1", 0o755),
        ("install.ps1", 0o755),
        ("nexcab-service.ps1", 0o755),
        ("uninstall.ps1", 0o755),
    ],
    read: zip::read,
};

#[cfg(unix)]
const NATIVE: &Format = &LINUX;
#[cfg(windows)]
const NATIVE: &Format = &WINDOWS;

type Visitor<'a> = dyn FnMut(Member<'_>, &mut dyn Read) -> Result<()> + 'a;

struct Format {
    platform: &'static str,
    files: &'static [(&'static str, u32)],
    read: fn(&[u8], Option<Instant>, &mut Visitor<'_>) -> Result<()>,
}

#[derive(Clone, Copy)]
struct Member<'a> {
    name: &'a str,
    mode: u32,
    size: u64,
    directory: bool,
}

impl<'a> Member<'a> {
    fn checked(raw: &'a str, mode: u32, size: u64, directory: bool) -> Result<Self> {
        let name = if directory {
            raw.strip_suffix('/').unwrap_or(raw)
        } else {
            raw
        };
        if !safe_relative(name) {
            return Err(rejected(format!(
                "archive contains an unsafe path: {raw:?}"
            )));
        }
        if directory && size != 0 {
            return Err(rejected(format!("archive directory contains data: {name}")));
        }
        Ok(Self {
            name,
            mode,
            size,
            directory,
        })
    }
}

struct Timed<R> {
    reader: R,
    until: Option<Instant>,
}

impl<R> Timed<R> {
    fn new(reader: R, until: Option<Instant>) -> Self {
        Self { reader, until }
    }
}

impl<R: Read> Read for Timed<R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.until.is_some_and(|until| Instant::now() >= until) {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "archive read timed out",
            ));
        }
        self.reader.read(buffer)
    }
}

struct Measured<'a> {
    reader: &'a mut dyn Read,
    hash: Sha256,
    size: u64,
}

impl Read for Measured<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.reader.read(buffer)?;
        self.hash.update(&buffer[..count]);
        self.size += count as u64;
        Ok(count)
    }
}

struct VerifiedFile {
    sha256: String,
    mode: u32,
    size: u64,
}

pub(super) fn extract(source: &Path, expected: &str, dest: &Path) -> Result<Package> {
    extract_using(source, expected, dest, NATIVE)
}

/// Inspect the exact bytes selected by an independent digest without extracting them.
pub(super) fn verify_release(archive: &[u8], expected: &str, version: &str) -> Result<()> {
    if !sha256(archive).eq_ignore_ascii_case(expected) {
        return Err(rejected("external archive SHA-256 mismatch"));
    }
    let manifest = verify(
        archive,
        NATIVE,
        Some(Instant::now() + Duration::from_secs(120)),
    )?;
    if manifest["version"] != version || manifest["channel"] != "release" {
        return Err(rejected("not the requested official release"));
    }
    Ok(())
}

pub(super) fn matches_manifest_inventory(entries: &[Value]) -> bool {
    let mut expected = SHARED
        .iter()
        .chain(NATIVE.files)
        .map(|&(path, _)| path)
        .filter(|path| !matches!(*path, "manifest.json" | "SHA256SUMS"));
    entries.len() == expected.clone().count()
        && expected.all(|path| entries.iter().filter(|entry| entry["path"] == path).count() == 1)
}

fn extract_using(source: &Path, expected: &str, dest: &Path, format: &Format) -> Result<Package> {
    if !is_digest(expected) {
        return Err(rejected("archive requires a 64-digit SHA-256 digest"));
    }
    if !plain_file(source) {
        return Err(rejected("archive not found or unsafe"));
    }
    // The caller owns the isolated source and destination parent. Retain these
    // same compressed bytes for both passes so a reopened path cannot swap them.
    let archive =
        fs::read(source).map_err(|err| rejected(format!("cannot read archive: {err}")))?;
    if !sha256(&archive).eq_ignore_ascii_case(expected) {
        return Err(rejected("external archive SHA-256 mismatch"));
    }

    let deadline =
        (format.platform == "windows").then(|| Instant::now() + Duration::from_secs(120));
    let manifest = verify(&archive, format, deadline)?;
    create_private(dest).map_err(|err| rejected(err.to_string()))?;
    let bin = dest.join("bin");
    create_private(&bin).map_err(|err| rejected(err.to_string()))?;
    (format.read)(&archive, deadline, &mut |member, data| {
        if !member.directory {
            let mut file = new_file(&dest.join(member.name), member.mode)
                .map_err(|err| rejected(err.to_string()))?;
            io::copy(data, &mut file)
                .map_err(|err| rejected(format!("cannot extract {}: {err}", member.name)))?;
        }
        Ok(())
    })?;
    #[cfg(unix)]
    super::files::set_mode(&bin, 0o755).map_err(|err| rejected(err.to_string()))?;
    Ok(Package {
        dir: dest.to_path_buf(),
        manifest,
    })
}

fn verify(archive: &[u8], format: &Format, deadline: Option<Instant>) -> Result<Value> {
    let expected: BTreeMap<_, _> = SHARED.iter().chain(format.files).copied().collect();
    let mut files = BTreeMap::new();
    let mut bin_seen = false;
    let mut manifest = None;
    let mut sums = None;
    (format.read)(archive, deadline, &mut |member, input| {
        let Member {
            name,
            mode,
            size,
            directory,
        } = member;
        if directory {
            if name != "bin" || mode != 0o755 || bin_seen {
                return Err(rejected(format!(
                    "unexpected or duplicate archive directory: {name}/"
                )));
            }
            bin_seen = true;
            return Ok(());
        }
        if files.contains_key(name) {
            return Err(rejected(format!(
                "archive contains a duplicate entry: {name}"
            )));
        }
        let expected_mode = expected
            .get(name)
            .ok_or_else(|| rejected(format!("unexpected archive member: {name}")))?;
        if mode != *expected_mode {
            return Err(rejected(format!("archive mode mismatch for {name}")));
        }
        let mut data = Measured {
            reader: input,
            hash: Sha256::new(),
            size: 0,
        };
        match name {
            "manifest.json" => {
                manifest = Some(
                    serde_json::from_reader(BufReader::new(&mut data))
                        .map_err(|err| rejected(format!("invalid manifest.json: {err}")))?,
                );
            }
            "SHA256SUMS" => sums = Some(read_sums(BufReader::new(&mut data), &expected)?),
            _ => {}
        }
        io::copy(&mut data, &mut io::sink())
            .map_err(|err| rejected(format!("cannot read archive member {name}: {err}")))?;
        if data.size != size {
            return Err(rejected(format!("archive size mismatch for {name}")));
        }
        files.insert(
            name.to_owned(),
            VerifiedFile {
                sha256: hex::encode(data.hash.finalize()),
                mode,
                size,
            },
        );
        Ok(())
    })?;
    for name in expected.keys() {
        if !files.contains_key(*name) {
            return Err(rejected(format!("archive is missing {name}")));
        }
    }
    let manifest = manifest.ok_or_else(|| rejected("archive is missing manifest.json"))?;
    let sums = sums.ok_or_else(|| rejected("archive is missing SHA256SUMS"))?;
    verify_inventory(&manifest, &sums, &files, format)?;
    Ok(manifest)
}

fn read_sums(
    input: impl BufRead,
    expected: &BTreeMap<&str, u32>,
) -> Result<BTreeMap<String, String>> {
    let mut sums = BTreeMap::new();
    for line in input.lines() {
        let line = line.map_err(|err| rejected(format!("invalid SHA256SUMS: {err}")))?;
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (digest, name) = line
            .split_once("  ")
            .filter(|(digest, name)| is_digest(digest) && safe_relative(name))
            .ok_or_else(|| rejected("malformed SHA256SUMS entry"))?;
        if name == "SHA256SUMS" || !expected.contains_key(name) {
            return Err(rejected(format!("unexpected path in SHA256SUMS: {name}")));
        }
        if sums
            .insert(name.to_owned(), digest.to_ascii_lowercase())
            .is_some()
        {
            return Err(rejected("duplicate SHA256SUMS entry"));
        }
    }
    Ok(sums)
}

fn verify_inventory(
    manifest: &Value,
    sums: &BTreeMap<String, String>,
    files: &BTreeMap<String, VerifiedFile>,
    format: &Format,
) -> Result<()> {
    if manifest["product"] != "nexcab"
        || manifest["platform"] != format.platform
        || manifest["arch"] != std::env::consts::ARCH
    {
        return Err(rejected(
            "package product, platform or architecture mismatch",
        ));
    }
    if sums.len() != files.len() - 1 {
        return Err(rejected(
            "SHA256SUMS does not cover exactly the packaged files",
        ));
    }
    for (name, file) in files.iter().filter(|(name, _)| *name != "SHA256SUMS") {
        if sums.get(name) != Some(&file.sha256) {
            return Err(rejected(format!(
                "SHA256SUMS digest missing or mismatched for {name}"
            )));
        }
    }

    let declared = manifest["files"]
        .as_array()
        .ok_or_else(|| rejected("manifest.json does not list packaged files"))?;
    let mut paths = std::collections::BTreeSet::new();
    for entry in declared {
        let name = entry["path"]
            .as_str()
            .filter(|name| safe_relative(name) && !matches!(*name, "manifest.json" | "SHA256SUMS"))
            .ok_or_else(|| rejected("manifest lists an unsafe or reserved path"))?;
        if !paths.insert(name) {
            return Err(rejected(format!("manifest lists a duplicate path: {name}")));
        }
        let file = files
            .get(name)
            .ok_or_else(|| rejected(format!("manifest file missing from archive: {name}")))?;
        if entry["size"].as_u64() != Some(file.size) {
            return Err(rejected(format!("manifest size mismatch for {name}")));
        }
        if entry["sha256"] != file.sha256 {
            return Err(rejected(format!("manifest digest mismatch for {name}")));
        }
        if entry["mode"] != format!("{:04o}", file.mode) {
            return Err(rejected(format!("manifest mode mismatch for {name}")));
        }
    }
    if paths.len() != files.len() - 2 {
        return Err(rejected(
            "archive contains a file that is not in the manifest",
        ));
    }
    Ok(())
}
