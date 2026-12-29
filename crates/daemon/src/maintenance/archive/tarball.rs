use super::{Member, Result, Timed, Visitor, rejected};
use flate2::bufread::MultiGzDecoder;
use std::{io::Read, str, time::Instant};

pub(super) fn read(bytes: &[u8], deadline: Option<Instant>, visit: &mut Visitor<'_>) -> Result<()> {
    let make_error = |err| rejected(format!("invalid distribution tar: {err}"));
    let decoder = MultiGzDecoder::new(bytes);
    let mut archive = tar::Archive::new(Timed::new(decoder, deadline));
    for entry in archive.entries().map_err(make_error)?.raw(true) {
        let mut entry = entry.map_err(make_error)?;
        let header = entry
            .header()
            .as_ustar()
            .filter(|header| header.prefix == [0; 155])
            .ok_or_else(|| rejected("unsupported distribution tar header"))?;
        // Narrow tar's format to the packager's short USTAR names, standard
        // octal fields and actual regular or directory flags.
        if !octal(&header.mode) || !octal(&header.size) {
            return Err(rejected("unsupported distribution tar mode or size"));
        }
        let directory = match header.typeflag {
            [b'0'] => false,
            [b'5'] => true,
            [b'2'] => return Err(rejected("archive contains a symlink")),
            _ => return Err(rejected("unsupported distribution tar entry type")),
        };
        let name = header
            .name
            .split(|byte| *byte == 0)
            .next()
            .unwrap_or_default();
        let name = str::from_utf8(name)
            .map_err(|_| rejected("invalid UTF-8 distribution tar name"))?
            .to_owned();
        let mode = entry.header().mode().map_err(make_error)?;
        let member = Member::checked(&name, mode, entry.size(), directory)?;
        visit(member, &mut entry)?;
    }

    // tar consumes the first zero record. Require the second and reject
    // subsequent nonzero data, including any hidden members after the marker.
    let mut decoder = archive.into_inner();
    let mut buffer = [0; 8192];
    let mut trailing = 0_u64;
    loop {
        let size = decoder.read(&mut buffer).map_err(make_error)?;
        if size == 0 {
            break;
        }
        if buffer[..size].iter().any(|byte| *byte != 0) {
            return Err(rejected("invalid distribution tar ending"));
        }
        trailing += size as u64;
    }
    if trailing < 512 || !trailing.is_multiple_of(512) {
        return Err(rejected("invalid distribution tar ending"));
    }
    Ok(())
}

fn octal(field: &[u8]) -> bool {
    let text = field.split(|byte| *byte == 0).next().unwrap_or_default();
    str::from_utf8(text).is_ok_and(|text| {
        let digits = text.trim_matches(' ');
        !digits.is_empty() && digits.bytes().all(|digit| matches!(digit, b'0'..=b'7'))
    })
}
