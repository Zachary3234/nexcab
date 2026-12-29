use super::*;
use std::collections::BTreeMap;

#[derive(Debug)]
struct Volume {
    name: &'static str,
    device: u64,
    bytes: u64,
    available: u64,
}

#[cfg(unix)]
fn available_bytes(blocks: u64, unit: u64) -> Result<u64> {
    blocks
        .checked_mul(unit)
        .filter(|_| unit > 0)
        .ok_or_else(|| rejected("cannot determine available filesystem space"))
}

#[cfg(unix)]
fn space(path: &Path) -> Result<(u64, u64)> {
    use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
    let device = fs::metadata(path)?.dev();
    let path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|_| rejected("invalid volume path"))?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: path is NUL-terminated, stat is writable and only read on success.
    if unsafe { libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    // SAFETY: statvfs initialized stat above.
    let stat = unsafe { stat.assume_init() };
    // f_bavail counts fundamental blocks, not the preferred I/O block size.
    let blocks: u64 = stat.f_bavail;
    let unit: u64 = stat.f_frsize;
    Ok((device, available_bytes(blocks, unit)?))
}

fn volume(name: &'static str, mut path: &Path, bytes: u64) -> Result<Volume> {
    while !exists(path) {
        path = parent(path)?;
    }
    #[cfg(windows)]
    let (device, available) = service::space_windows(path)?;
    #[cfg(unix)]
    let (device, available) = space(path)?;
    Ok(Volume {
        name,
        device,
        bytes,
        available,
    })
}

fn grouped(items: Vec<Volume>, reserve: u64) -> Result<Vec<Volume>> {
    let mut groups = BTreeMap::new();
    for v in items {
        let entry = groups.entry(v.device).or_insert(Volume {
            name: v.name,
            device: v.device,
            bytes: reserve,
            available: v.available,
        });
        entry.bytes = entry
            .bytes
            .checked_add(v.bytes)
            .ok_or_else(|| rejected("space budget overflow"))?;
        entry.available = entry.available.min(v.available);
    }
    Ok(groups.into_values().collect())
}

pub(super) fn check(
    ctx: &Context,
    pkg: &Package,
    backup: &Path,
    backed_up: bool,
    checks: &mut Vec<Value>,
) -> Result<()> {
    let stage = directory_size(&pkg.dir)?;
    let db = fs::metadata(&ctx.db_path)?.len();
    let config = fs::metadata(&ctx.config_path)?.len();
    let services = ctx.home.join("services");
    let bytes = [
        directory_size(&ctx.program_dir)?,
        db,
        config,
        directory_size(&ctx.home.join("identity"))?,
        if exists(&services) {
            directory_size(&services)?
        } else {
            0
        },
    ]
    .into_iter()
    .try_fold(0u64, u64::checked_add)
    .ok_or_else(|| rejected("backup size overflow"))?;
    let total = stage
        .checked_add(db)
        .and_then(|n| n.checked_add(bytes))
        .ok_or_else(|| rejected("space budget overflow"))?;
    let reserve = (64 << 20).max(total / 10);
    let mut items = vec![
        volume("prefix", parent(&ctx.program_dir)?, stage)?,
        volume("home", &ctx.data_dir, db)?,
        volume("config", &ctx.home, config)?,
    ];
    if !backed_up {
        items.push(volume("backup", parent(backup)?, bytes)?);
    }
    for v in grouped(items, reserve)? {
        let name = format!("space-{}", v.name);
        let detail = format!("{name}: need {}, free {}", v.bytes, v.available);
        checked(checks, &name, v.available >= v.bytes, detail)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn required_space_is_grouped_by_volume_including_headroom_once() {
        let items = |devices: [u64; 3], free: [u64; 3]| {
            ["prefix", "home", "backup"]
                .into_iter()
                .enumerate()
                .map(|(i, name)| Volume {
                    name,
                    device: devices[i],
                    available: free[i],
                    bytes: 10,
                })
                .collect()
        };
        let shared = grouped(items([1, 1, 1], [40, 38, 33]), 4).unwrap();
        assert_eq!(shared.len(), 1);
        assert_eq!((shared[0].bytes, shared[0].available), (34, 33));
        for n in 0..3 {
            let mut space = [14; 3];
            space[n] = 13;
            let volumes = grouped(items([1, 2, 3], space), 4).unwrap();
            assert_eq!(volumes.iter().filter(|v| v.bytes > v.available).count(), 1);
            assert_eq!(volumes[n].bytes, 14);
            assert_eq!(volumes[n].available, 13);
        }
        assert!(grouped(items([1, 1, 1], [0; 3]), u64::MAX).is_err());
    }
    #[test]
    #[cfg(unix)]
    fn available_space_uses_fundamental_units() {
        assert_eq!(available_bytes(10, 512).unwrap(), 5120);
        assert!(available_bytes(10, 0).is_err());
        assert!(available_bytes(u64::MAX, 4096).is_err());
        assert!(space(Path::new(".")).is_ok());
    }
}
