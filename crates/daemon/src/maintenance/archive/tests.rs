use super::*;
use flate2::{Compression, write::DeflateEncoder};
use rawzip::{CompressionMethod, Header, ZipArchive, ZipArchiveWriter, extra_fields::ExtraFieldId};
use serde_json::json;
use std::io::Write;

pub(in crate::maintenance) fn release_fixture(channel: &str) -> Vec<u8> {
    let members = files(NATIVE, |manifest| manifest["channel"] = json!(channel));
    #[cfg(unix)]
    return tar_archive(&members, None);
    #[cfg(windows)]
    return zip_archive(&members, &["bin/"]);
}

struct Fixture {
    name: String,
    mode: u32,
    data: Vec<u8>,
}

impl Fixture {
    fn new(name: &str, mode: u32, data: impl Into<Vec<u8>>) -> Self {
        Self {
            name: name.to_owned(),
            mode,
            data: data.into(),
        }
    }
}

fn files(format: &Format, update_manifest: impl FnOnce(&mut Value)) -> Vec<Fixture> {
    let mut files: Vec<_> = SHARED
        .iter()
        .chain(format.files)
        .filter(|(name, _)| !matches!(*name, "manifest.json" | "SHA256SUMS"))
        .map(|&(name, mode)| Fixture::new(name, mode, name.as_bytes()))
        .collect();
    let records: Vec<_> = files
        .iter()
        .map(|file| {
            json!({
                "path": file.name,
                "size": file.data.len(),
                "sha256": sha256(&file.data),
                "mode": format!("{:04o}", file.mode),
                "type": if file.mode == 0o755 { "exec" } else { "file" },
            })
        })
        .collect();
    let mut manifest = json!({
        "product": "nexcab",
        "platform": format.platform,
        "arch": std::env::consts::ARCH,
        "version": "0.1.0",
        "files": records,
    });
    update_manifest(&mut manifest);
    files.push(Fixture::new(
        "manifest.json",
        0o644,
        serde_json::to_vec(&manifest).unwrap(),
    ));
    let sums: String = files
        .iter()
        .map(|file| format!("{}  {}\n", sha256(&file.data), file.name))
        .collect();
    files.push(Fixture::new("SHA256SUMS", 0o644, sums.into_bytes()));
    files
}

fn zip_archive(files: &[Fixture], directories: &[&str]) -> Vec<u8> {
    let mut zip = ZipArchiveWriter::new(Vec::new());
    for dirname in directories {
        zip.new_dir(*dirname)
            .unix_permissions(0o755)
            .create()
            .unwrap();
    }
    for file in files {
        let (mut entry, config) = zip
            .new_file(file.name.as_str())
            .unix_permissions(file.mode)
            .compression_method(CompressionMethod::DEFLATE)
            .start()
            .unwrap();
        let encoder = DeflateEncoder::new(&mut entry, Compression::default());
        let mut data = config.wrap(encoder);
        data.write_all(&file.data).unwrap();
        let (encoder, descriptor) = data.finish().unwrap();
        encoder.finish().unwrap();
        entry.finish(descriptor).unwrap();
    }
    zip.finish().unwrap()
}

#[cfg(unix)]
fn tar_archive(files: &[Fixture], special: Option<tar::EntryType>) -> Vec<u8> {
    use flate2::write::GzEncoder;

    let stream = GzEncoder::new(Vec::new(), Compression::default());
    let mut tar = tar::Builder::new(stream);
    let mut header = tar::Header::new_ustar();
    header.set_mode(0o755);
    header.set_entry_type(special.unwrap_or(tar::EntryType::Directory));
    header.set_size(0);
    tar.append_data(&mut header, "bin/", io::empty()).unwrap();
    for file in files {
        let mut header = tar::Header::new_ustar();
        header.set_mode(file.mode);
        header.set_entry_type(tar::EntryType::Regular);
        header.set_size(file.data.len() as u64);
        tar.append_data(&mut header, &file.name, file.data.as_slice())
            .unwrap();
    }
    tar.into_inner().unwrap().finish().unwrap()
}

fn reject(archive: &[u8], format: &Format, expected: Option<&str>, diagnostic: &str) {
    let root = tempfile::tempdir().unwrap();
    let source = root.path().join("archive");
    let destination = root.path().join("output");
    fs::write(&source, archive).unwrap();
    let digest = sha256(archive);
    let err = extract_using(&source, expected.unwrap_or(&digest), &destination, format)
        .expect_err("expected an invalid archive");
    assert_eq!(err.code, 2);
    assert!(err.to_string().contains(diagnostic), "{err}");
    assert!(!destination.exists());
}

fn accept(archive: &[u8], format: &Format, expected: &[Fixture]) {
    let root = crate::maintenance::files::tempdir(&tempfile::Builder::new()).unwrap();
    let source = root.path().join("archive");
    let destination = root.path().join("output");
    fs::write(&source, archive).unwrap();
    let digest = sha256(archive).to_ascii_uppercase();
    let package = extract_using(&source, &digest, &destination, format).unwrap();
    assert_eq!(package.dir, destination);
    assert_eq!(package.manifest["platform"], format.platform);
    for file in expected {
        let path = destination.join(&file.name);
        assert_eq!(fs::read(&path).unwrap(), file.data, "{}", file.name);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(
                fs::metadata(&path).unwrap().permissions().mode() & 0o7777,
                file.mode
            );
        }
    }

    let keep = destination.join("sentinel");
    fs::write(&keep, "keep").unwrap();
    let err = extract_using(&source, &digest, &destination, format)
        .expect_err("expected the destination to be refused");
    assert_eq!(err.code, 2);
    assert_eq!(fs::read(keep).unwrap(), b"keep");
    assert_eq!(
        fs::read(destination.join("manifest.json")).unwrap(),
        expected
            .iter()
            .find(|file| file.name == "manifest.json")
            .unwrap()
            .data
    );
}

#[test]
fn exact_zip_package_extracts_with_or_without_an_explicit_bin_directory() {
    let entries = files(&WINDOWS, |_| {});
    accept(&zip_archive(&entries, &[]), &WINDOWS, &entries);
    accept(&zip_archive(&entries, &["bin/"]), &WINDOWS, &entries);
}

#[cfg(unix)]
#[test]
fn exact_tar_package_preserves_modes_and_rejects_link_or_metadata_entries() {
    let entries = files(&LINUX, |_| {});
    accept(&tar_archive(&entries, None), &LINUX, &entries);
    reject(
        &tar_archive(&entries, Some(tar::EntryType::Symlink)),
        &LINUX,
        None,
        "symlink",
    );
    reject(
        &tar_archive(&entries, Some(tar::EntryType::XHeader)),
        &LINUX,
        None,
        "entry type",
    );
}

#[test]
fn reject_wrong_external_hash_before_parsing_and_the_wrong_package_identity() {
    reject(
        b"not a ZIP",
        &WINDOWS,
        Some(&"f".repeat(64)),
        "external archive SHA-256 mismatch",
    );
    for (key, value) in [
        ("product", "other"),
        ("platform", "linux"),
        ("arch", "bogus"),
    ] {
        let contents = files(&WINDOWS, |manifest| manifest[key] = json!(value));
        reject(
            &zip_archive(&contents, &[]),
            &WINDOWS,
            None,
            "product, platform or architecture mismatch",
        );
    }
}

#[test]
fn reject_manifest_and_checksum_inconsistencies_before_writing() {
    for (key, value, diagnostic) in [
        ("size", json!(0), "manifest size mismatch"),
        ("sha256", json!("0".repeat(64)), "manifest digest mismatch"),
        ("mode", json!("0777"), "manifest mode mismatch"),
        ("path", json!("../outside"), "manifest lists an unsafe"),
    ] {
        let entries = files(&WINDOWS, |manifest| manifest["files"][0][key] = value);
        reject(&zip_archive(&entries, &[]), &WINDOWS, None, diagnostic);
    }
    let mut entries = files(&WINDOWS, |_| {});
    let sums = entries
        .iter_mut()
        .find(|file| file.name == "SHA256SUMS")
        .unwrap();
    sums.data[0] = if sums.data[0] == b'0' { b'1' } else { b'0' };
    reject(
        &zip_archive(&entries, &[]),
        &WINDOWS,
        None,
        "SHA256SUMS digest missing or mismatched",
    );
}

#[test]
fn reject_extras_and_directory_conflicts_without_creating_a_tree() {
    for name in [
        "bin/helper.exe",
        "BIN/nexcab.exe",
        "bin",
        "NUL.txt",
        "bin/test/.",
    ] {
        let mut entries = files(&WINDOWS, |_| {});
        entries.push(Fixture::new(name, 0o755, b"extra"));
        reject(&zip_archive(&entries, &[]), &WINDOWS, None, "member");
    }
    let mut entries = files(&WINDOWS, |_| {});
    entries.push(Fixture::new("bin/nexcab.exe", 0o755, b"duplicate"));
    reject(
        &zip_archive(&entries, &[]),
        &WINDOWS,
        None,
        "duplicate entry",
    );
    entries.pop();
    reject(
        &zip_archive(&entries, &["stray/"]),
        &WINDOWS,
        None,
        "archive directory",
    );
}

fn unicode_fixture(name: &str, unicode: &str, header: Header) -> Vec<u8> {
    let mut archive = ZipArchiveWriter::new(Vec::new());
    let field = [
        &[1],
        &rawzip::crc32(name.as_bytes()).to_le_bytes()[..],
        unicode.as_bytes(),
    ]
    .concat();
    let (mut entry, config) = archive
        .new_file(name)
        .unix_permissions(0o644)
        .extra_field(ExtraFieldId::INFO_ZIP_UNICODE_PATH, &field, header)
        .unwrap()
        .start()
        .unwrap();
    let mut output = config.wrap(&mut entry);
    output.write_all(b"archive data").unwrap();
    let (_, descriptor) = output.finish().unwrap();
    entry.finish(descriptor).unwrap();
    archive.finish().unwrap()
}

fn read_zip(contents: &[u8]) -> Result<Vec<String>> {
    let mut names = Vec::new();
    zip::read(contents, None, &mut |member, _| {
        names.push(member.name.to_owned());
        Ok(())
    })?;
    Ok(names)
}

#[test]
fn reject_original_name_utf8_flag_and_unicode_extra_disagreements() {
    let name = "doc/说明.txt";
    let valid = unicode_fixture(name, name, Header::default());
    assert_eq!(read_zip(&valid).unwrap(), [name]);
    let mut wrong_original_name = valid.clone();
    wrong_original_name[30] = b'x';
    assert!(
        read_zip(&wrong_original_name)
            .unwrap_err()
            .to_string()
            .contains("inconsistent ZIP member name")
    );
    let mut wrong_flag = valid;
    wrong_flag[7] ^= 0x08;
    assert!(
        read_zip(&wrong_flag)
            .unwrap_err()
            .to_string()
            .contains("inconsistent ZIP member name")
    );
    for location in [Header::LOCAL, Header::CENTRAL] {
        let invalid = unicode_fixture(name, "doc/other.txt", location);
        assert!(
            read_zip(&invalid)
                .unwrap_err()
                .to_string()
                .contains("conflicting ZIP Unicode member name")
        );
    }
}

#[test]
fn reject_zip_crc_corruption_and_reparse_attributes() {
    let mut archive = unicode_fixture("document", "document", Header::default());
    let zip = ZipArchive::from_slice(&archive).unwrap();
    let central = zip.entries().next_entry().unwrap().unwrap();
    let entry = zip.get_entry(central.wayfinder()).unwrap();
    let offset = entry.compressed_data_range().0 as usize;
    let central_offset = central.central_directory_offset() as usize;

    let mut reparse = archive.clone();
    reparse[central_offset + 39] |= 0x04;
    assert!(
        read_zip(&reparse)
            .unwrap_err()
            .to_string()
            .contains("reparse point")
    );
    archive[offset] ^= 1;
    let err = read_zip(&archive).unwrap_err();
    assert_eq!(err.code, 2);
    assert!(
        err.to_string().to_ascii_lowercase().contains("checksum"),
        "{err}"
    );
}

#[cfg(unix)]
#[test]
fn reject_truncated_tar_ending_or_members_hidden_after_it() {
    use flate2::{read::GzDecoder, write::GzEncoder};

    let members = files(&LINUX, |_| {});
    let compressed = tar_archive(&members, None);
    let mut raw = Vec::new();
    GzDecoder::new(compressed.as_slice())
        .read_to_end(&mut raw)
        .unwrap();
    for modified in [
        &raw[..raw.len() - 512],
        &[raw.as_slice(), raw.as_slice()].concat(),
    ] {
        let mut output = GzEncoder::new(Vec::new(), Compression::default());
        output.write_all(modified).unwrap();
        reject(
            &output.finish().unwrap(),
            &LINUX,
            None,
            "invalid distribution tar ending",
        );
    }
}

#[test]
fn check_fflate_local_only_descriptor_against_central_directory() {
    let name = "file";
    let mut bytes = unicode_fixture(name, name, Header::default());
    let archive = ZipArchive::from_slice(&bytes).unwrap();
    let central = archive.entries().next_entry().unwrap().unwrap();
    let entry = archive.get_entry(central.wayfinder()).unwrap();
    let end = entry.compressed_data_range().1 as usize;
    let central_offset = central.central_directory_offset() as usize;

    assert_ne!(bytes[central_offset + 8] & 8, 0);
    bytes[central_offset + 8] &= !8;
    assert_eq!(read_zip(&bytes).unwrap(), [name]);
    bytes[end + 4] ^= 1;
    assert!(
        read_zip(&bytes)
            .unwrap_err()
            .to_string()
            .contains("local data descriptor")
    );
}
