use super::*;
use nexcab_daemon::storage::volume as filesystem;
use std::collections::BTreeMap;

const MIN_HEADROOM: u64 = 128 * 1024 * 1024;
const MIN_PAGE_SIZE: u64 = 512;
const WAL_HEADER_SIZE: u64 = 32;
const WAL_FRAME_HEADER_SIZE: u64 = 24;

pub(super) struct Outstanding {
    pub(super) backup: bool,
    pub(super) prepare: bool,
}

#[derive(Debug)]
struct Volume {
    name: &'static str,
    device: u64,
    bytes: u64,
    available: u64,
}

fn existing_parent(path: &Path) -> Result<&Path> {
    // Validate the destination and its ancestors. The existing directory used
    // to measure space can be a Windows drive root.
    check_ancestors(path)?;
    let mut path = parent(path)?;
    while !exists(path) {
        path = parent(path)?;
    }
    if !plain_dir(path) {
        return Err(rejected(format!(
            "cannot determine the storage volume for {}",
            path.display()
        )));
    }
    Ok(path)
}

fn local_parent<'a>(path: &'a Path, label: &str) -> Result<&'a Path> {
    let path = existing_parent(path)?;
    filesystem::require_local(path).map_err(|error| {
        rejected(format!(
            "{label} requires a supported local volume: {error}"
        ))
    })?;
    Ok(path)
}

fn volume(name: &'static str, path: &Path, bytes: u64) -> Result<Volume> {
    #[cfg(windows)]
    let (device, available) = service::space_windows(path)?;
    #[cfg(unix)]
    let (device, available) = {
        use std::os::unix::fs::MetadataExt;
        (
            fs::metadata(path)?.dev(),
            filesystem::available_bytes(path)?,
        )
    };
    Ok(Volume {
        name,
        device,
        bytes,
        available,
    })
}

fn overflow() -> Error {
    rejected("space budget overflow")
}

fn grouped(items: Vec<Volume>, min_headroom: u64) -> Result<Vec<Volume>> {
    let mut groups = BTreeMap::new();
    for v in items {
        let entry = groups.entry(v.device).or_insert(Volume {
            name: v.name,
            device: v.device,
            bytes: 0,
            available: v.available,
        });
        entry.bytes = entry.bytes.checked_add(v.bytes).ok_or_else(overflow)?;
        entry.available = entry.available.min(v.available);
    }
    groups
        .into_values()
        .map(|mut volume| {
            let headroom = min_headroom.max(volume.bytes / 10);
            volume.bytes = volume.bytes.checked_add(headroom).ok_or_else(overflow)?;
            Ok(volume)
        })
        .collect()
}

fn wal_bytes(db: u64) -> Result<u64> {
    // Allow a full image of the database in the WAL, including the framing
    // overhead at SQLite's smallest page size.
    db.div_ceil(MIN_PAGE_SIZE)
        .checked_mul(WAL_FRAME_HEADER_SIZE)
        .and_then(|frame_headers| db.checked_add(frame_headers))
        .and_then(|framed| framed.checked_add(WAL_HEADER_SIZE))
        .ok_or_else(overflow)
}

pub(super) fn check(
    ctx: &Context,
    pkg: &Package,
    staged: &stage::Paths,
    backup: &Path,
    db: u64,
    work: Outstanding,
    checks: &mut Vec<Value>,
) -> Result<()> {
    let database_dir = local_parent(&staged.db, "database staging")?;
    let backup_db = backup.join(backup::BACKUP_DB);
    let backup_dir = local_parent(&backup_db, "backup destination")?;
    let wal = wal_bytes(db)?;
    let copy = if work.prepare || work.backup {
        db.checked_add(wal).ok_or_else(overflow)?
    } else {
        0
    };
    let config = if work.prepare || work.backup {
        fs::metadata(&ctx.config_path)?.len()
    } else {
        0
    };
    let (program_stage, config_stage, database_stage) = if work.prepare {
        (directory_size(&pkg.dir)?, config, copy)
    } else {
        // Existing staging is already reflected in free space. Keep space
        // for the WAL of the first run after the switch.
        (0, 0, wal)
    };
    let mut items = vec![
        volume("prefix", existing_parent(&staged.program)?, program_stage)?,
        volume("home", database_dir, database_stage)?,
        volume("config", existing_parent(&staged.config)?, config_stage)?,
    ];
    if work.backup {
        let services = ctx.home.join("services");
        let bytes = [
            directory_size(&ctx.program_dir)?,
            copy,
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
        .ok_or_else(overflow)?;
        items.push(volume("backup", backup_dir, bytes)?);
    }
    for v in grouped(items, MIN_HEADROOM)? {
        let name = format!("space-{}", v.name);
        let detail = format!("{name}: need {}, free {}", v.bytes, v.available);
        checked(checks, &name, v.available >= v.bytes, detail)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn drive_root_is_a_space_probe_but_not_a_destination() {
        // The workspace drive on CI may carry an untrusted root ACL, and the
        // temporary path may use a short name. Probe the trusted long-name
        // drive root that contains the standard temporary directory.
        let resolved = std::fs::canonicalize(std::env::temp_dir()).unwrap();
        let text = resolved.to_string_lossy();
        let directory = match text.strip_prefix(r"\\?\") {
            Some(rest) => std::path::PathBuf::from(rest),
            None => std::path::PathBuf::from(text.as_ref()),
        };
        let root = directory.ancestors().last().unwrap();
        assert_ne!(root, directory);
        let name = format!("nexcab.stage-space-test-{}", std::process::id());
        let sibling_stage = root.join(&name);
        let backup_file = root.join(&name).join(backup::BACKUP_DB);
        let nested_stage = directory.join(name);
        assert!(!exists(&sibling_stage));

        let program_volume = volume("prefix", existing_parent(&sibling_stage).unwrap(), 0).unwrap();
        let backup_volume =
            volume("backup", local_parent(&backup_file, "backup").unwrap(), 0).unwrap();
        let nested_volume = volume("prefix", existing_parent(&nested_stage).unwrap(), 0).unwrap();
        assert_eq!(existing_parent(&sibling_stage).unwrap(), root);
        assert_eq!(existing_parent(&backup_file).unwrap(), root);
        assert_eq!(existing_parent(&nested_stage).unwrap(), directory);
        assert_eq!(program_volume.device, backup_volume.device);
        assert_eq!(program_volume.device, nested_volume.device);
        assert!(service::canonical_windows(root).is_err());
    }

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
    fn both_database_copies_contribute_their_wal_budget() {
        let db = 4096;
        let wal = wal_bytes(db).unwrap();
        assert_eq!(wal, 4320);
        let volume = |name| Volume {
            name,
            device: 1,
            bytes: db + wal,
            available: u64::MAX,
        };
        let shared = grouped(vec![volume("home"), volume("backup")], MIN_HEADROOM).unwrap();
        assert_eq!(shared[0].bytes, MIN_HEADROOM + 2 * (db + wal));
        assert!(wal_bytes(u64::MAX).is_err());
    }
}
