use super::{Member, Result, Timed, Visitor, rejected};
use flate2::bufread::DeflateDecoder;
use rawzip::{
    CompressionMethod, ZipArchive, ZipFileHeaderRecord, ZipSliceEntry, crc32,
    extra_fields::{ExtraFieldId, ExtraFields},
};
use std::{
    io::{self, BufReader, Read},
    str,
    time::Instant,
};

pub(super) fn read(bytes: &[u8], deadline: Option<Instant>, visit: &mut Visitor<'_>) -> Result<()> {
    let zip_error = |err| rejected(format!("invalid distribution ZIP: {err}"));
    let archive = ZipArchive::from_slice(bytes).map_err(zip_error)?;
    // The distribution is a standalone ZIP file on one disk, without a
    // preamble or data following the EOCD record.
    let eocd = archive.eocd_offset() as usize;
    if !bytes.starts_with(b"PK\x03\x04")
        || archive.end_offset() != bytes.len() as u64
        || bytes.get(eocd + 4..eocd + 8) != Some(&[0; 4])
    {
        return Err(rejected("invalid distribution ZIP bounds or disk number"));
    }

    let mut entries = archive.entries();
    let mut ranges = Vec::new();
    while let Some(central) = entries.next_entry().map_err(zip_error)? {
        let entry = archive.get_entry(central.wayfinder()).map_err(zip_error)?;
        let member = check_member(&central, &entry)?;
        let end = check_local_metadata(bytes, &central, &entry)?;
        if end > archive.directory_offset() {
            return Err(rejected("ZIP member overlaps the central directory"));
        }
        ranges.push((central.local_header_offset(), end));
        let data = entry.data();
        match central.compression_method() {
            CompressionMethod::STORE => {
                visit_data(member, entry.verifying_reader(data), deadline, visit)?;
            }
            CompressionMethod::DEFLATE => {
                let mut decoder = DeflateDecoder::new(BufReader::new(Timed::new(data, deadline)));
                visit_data(
                    member,
                    entry.verifying_reader(&mut decoder),
                    deadline,
                    visit,
                )?;
                if decoder.total_in() != data.len() as u64 {
                    return Err(rejected("ZIP member has extra compressed data"));
                }
            }
            _ => return Err(rejected("unsupported ZIP compression method")),
        }
    }
    ranges.sort_unstable();
    if ranges.len() as u64 != archive.entries_hint()
        || ranges.windows(2).any(|pair| pair[0].1 > pair[1].0)
    {
        return Err(rejected("ZIP member count mismatch or overlapping records"));
    }
    Ok(())
}

fn visit_data(
    member: Member<'_>,
    reader: impl Read,
    deadline: Option<Instant>,
    visit: &mut Visitor<'_>,
) -> Result<()> {
    let mut reader = Timed::new(reader, deadline);
    visit(member, &mut reader)?;
    // A verifier must observe EOF, including for a zero-length directory.
    io::copy(&mut reader, &mut io::sink())
        .map_err(|err| rejected(format!("invalid ZIP member {}: {err}", member.name)))?;
    Ok(())
}

fn check_member<'a>(
    central: &ZipFileHeaderRecord<'a>,
    entry: &ZipSliceEntry<'_>,
) -> Result<Member<'a>> {
    let central_path = central.file_path();
    let local = entry.local_header();
    let raw = central_path.as_bytes();
    let flags = central.flags();
    if raw != local.file_path().as_ref() || flags.is_utf8() != local.flags().is_utf8() {
        return Err(rejected("inconsistent ZIP member name"));
    }
    const DESCRIPTOR: u16 = 0x0008;
    if flags.bits() & !DESCRIPTOR != local.flags().bits() & !DESCRIPTOR
        || (flags.has_data_descriptor() && !local.flags().has_data_descriptor())
        || flags.bits() & !0x080e != 0
        || central.compression_method() != local.compression_method()
    {
        return Err(rejected(
            "unsupported or inconsistent ZIP member flags or compression",
        ));
    }
    check_unicode(raw, central.extra_fields())?;
    check_unicode(raw, local.extra_fields())?;
    if !flags.is_utf8() && !raw.is_ascii() {
        // The Windows distribution has ASCII member names. UTF-8 names need
        // an explicit flag so a legacy ZIP decoder cannot read a different path.
        return Err(rejected("ZIP member name requires the UTF-8 flag"));
    }
    // The raw path borrows the central directory bytes, not a normalized path.
    let name = str::from_utf8(raw).map_err(|_| rejected("invalid UTF-8 ZIP member name"))?;
    let attributes = central.external_attributes();
    let mode = attributes >> 16;
    let directory = name.ends_with('/');
    let file_type = mode & 0o170000;
    if file_type != 0 && file_type != if directory { 0o040000 } else { 0o100000 } {
        return Err(rejected("unsupported ZIP member type"));
    }
    if attributes & 0x400 != 0 {
        return Err(rejected("ZIP member is a reparse point"));
    }
    if !directory && attributes & 0x10 != 0 {
        return Err(rejected("inconsistent ZIP directory attributes"));
    }
    let member = Member::checked(
        name,
        mode & 0o7777,
        central.uncompressed_size_hint(),
        directory,
    )?;
    if member.name.split('/').any(unsafe_component) {
        return Err(rejected(format!("unsafe ZIP member: {name:?}")));
    }

    Ok(member)
}

fn check_local_metadata(
    bytes: &[u8],
    central: &ZipFileHeaderRecord<'_>,
    entry: &ZipSliceEntry<'_>,
) -> Result<u64> {
    let local = entry.local_header();
    let (_, end) = entry.compressed_data_range();
    let signature = b"PK\x07\x08";
    if let Some(descriptor) = entry
        .data_descriptor()
        .map_err(|err| rejected(format!("invalid ZIP data descriptor: {err}")))?
    {
        if descriptor.crc32() != central.crc32() {
            return Err(rejected("ZIP CRC mismatch in data descriptor"));
        }
        if descriptor.compressed_size() != central.compressed_size_hint()
            || descriptor.uncompressed_size() != central.uncompressed_size_hint()
        {
            return Err(rejected("ZIP member size differs from the data descriptor"));
        }
        let offset = central.central_directory_offset() as usize;
        // The sentinel in either raw size field selects the ZIP64 descriptor.
        let zip64 = bytes[offset + 20..offset + 28]
            .as_chunks::<4>()
            .0
            .contains(&[0xff; 4]);
        let signed = bytes[end as usize..].starts_with(signature);
        Ok(end + 12 + 8 * u64::from(zip64) + 4 * u64::from(signed))
    } else if local.flags().has_data_descriptor() {
        // fflate sets bit 3 only in the local header even though it emits a
        // signed 32-bit descriptor. Bind those bytes to the central metadata.
        let compressed = u32::try_from(central.compressed_size_hint())
            .map_err(|_| rejected("unsupported ZIP descriptor size"))?;
        let uncompressed = u32::try_from(central.uncompressed_size_hint())
            .map_err(|_| rejected("unsupported ZIP descriptor size"))?;
        let offset = end as usize;
        let mut expected = [0; 16];
        expected[..4].copy_from_slice(signature);
        expected[4..8].copy_from_slice(&central.crc32().to_le_bytes());
        expected[8..12].copy_from_slice(&compressed.to_le_bytes());
        expected[12..16].copy_from_slice(&uncompressed.to_le_bytes());
        if !bytes[offset..].starts_with(&expected) {
            return Err(rejected(
                "ZIP CRC or member size differs in the local data descriptor",
            ));
        }
        Ok(end + 16)
    } else {
        if local.crc32() != central.crc32()
            || local.compressed_size_hint() != central.compressed_size_hint()
            || local.uncompressed_size_hint() != central.uncompressed_size_hint()
        {
            return Err(rejected(
                "ZIP CRC or member size differs in the local header",
            ));
        }
        Ok(end)
    }
}

fn check_unicode(raw: &[u8], mut fields: ExtraFields<'_>) -> Result<()> {
    for (kind, data) in fields.by_ref() {
        if kind == ExtraFieldId::INFO_ZIP_UNICODE_PATH {
            let crc = crc32(raw).to_le_bytes();
            if data.first() != Some(&1)
                || data.get(1..5) != Some(&crc)
                || data.get(5..) != Some(raw)
            {
                return Err(rejected("conflicting ZIP Unicode member name"));
            }
        }
    }
    if !fields.remaining_bytes().is_empty() {
        return Err(rejected("malformed ZIP extra field"));
    }
    Ok(())
}

fn unsafe_component(part: &str) -> bool {
    if part.contains(['<', '>', '"', '|', '?', '*']) || part.ends_with([' ', '.']) {
        return true;
    }
    let base = part
        .split('.')
        .next()
        .unwrap_or_default()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    matches!(
        base.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || base
        .strip_prefix("COM")
        .or_else(|| base.strip_prefix("LPT"))
        .is_some_and(|suffix| {
            matches!(
                suffix,
                "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"
            )
        })
}
