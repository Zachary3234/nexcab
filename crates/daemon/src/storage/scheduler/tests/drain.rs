use super::{Database, Refusal, Role, StorageError, bound, start_runtime};
use crate::directory_store::StoreError;
use crate::runtime::RuntimeError;
use nexcab_platform::paths::{InstanceLock, LockError};
use rusqlite::Connection;
use std::{fs, path::Path, sync::Arc, thread, time::Instant};

#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

#[cfg(unix)]
const REPLACEMENT: &[u8] = b"replacement SHM object";

enum Change {
    None,
    #[cfg(unix)]
    WalPermissions,
    #[cfg(unix)]
    ShmObject,
}

#[test]
fn write_slot_returns_before_normal_wal_cleanup() {
    close_with_held_writer(Change::None);
}

#[cfg(unix)]
#[test]
fn wal_permissions_change_while_draining_preserves_the_commit_in_wal() {
    close_with_held_writer(Change::WalPermissions);
}

#[cfg(unix)]
#[test]
fn shm_object_change_while_draining_preserves_the_commit_in_wal() {
    close_with_held_writer(Change::ShmObject);
}

fn close_with_held_writer(change: Change) {
    let (temp, mut runtime) = start_runtime();
    let path = runtime.home().database_path();
    let lock_path = runtime.home().lock_path();
    let wal = path.with_extension("sqlite-wal");
    let shm = path.with_extension("sqlite-shm");
    #[cfg(unix)]
    let retained_shm = path.with_extension("sqlite-shm-retained");
    let scheduler = Arc::clone(&runtime.scheduler);
    let mut db = Database::attached(&scheduler, Role::Enrollment);

    let result = thread::scope(|threads| {
        let mut writer = db.write().unwrap();
        let tx = writer.begin_immediate().unwrap();
        tx.execute(
            "INSERT INTO local_aliases VALUES (?1, 'drain-probe')",
            ["a".repeat(64)],
        )
        .unwrap();
        runtime.stop_components_before(bound());
        let closables = runtime.take_closables();
        runtime.shutdown().unwrap();
        drop(runtime);
        let closing = threads.spawn(move || closables.close_storage_and_log());

        // Once the reader slots are empty the close worker still has to
        // collect the held writer before it can finish.
        let deadline = bound();
        let pool = scheduler.pool.as_ref().unwrap();
        while !pool
            .readers
            .iter()
            .all(|slot| slot.lock().unwrap().is_none())
        {
            assert!(Instant::now() < deadline, "reader slots were not collected");
            thread::yield_now();
        }
        assert!(!closing.is_finished());
        assert_eq!(scheduler.check(), Err(Refusal::Closed));
        assert!(matches!(
            InstanceLock::acquire(&lock_path),
            Err(LockError::Busy(_))
        ));

        match change {
            Change::None => {}
            #[cfg(unix)]
            Change::WalPermissions => {
                fs::set_permissions(&wal, fs::Permissions::from_mode(0o644)).unwrap();
            }
            #[cfg(unix)]
            Change::ShmObject => {
                fs::rename(&shm, &retained_shm).unwrap();
                fs::write(&shm, REPLACEMENT).unwrap();
                fs::set_permissions(&shm, fs::Permissions::from_mode(0o600)).unwrap();
            }
        }
        tx.commit().unwrap();
        drop(writer);
        closing.join().unwrap()
    });

    let _lock = InstanceLock::acquire(&lock_path).unwrap();
    let affected: Option<&Path> = match change {
        Change::None => None,
        #[cfg(unix)]
        Change::WalPermissions => {
            let mode = fs::metadata(&wal).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o644);
            Some(&wal)
        }
        #[cfg(unix)]
        Change::ShmObject => {
            assert_eq!(fs::read(&shm).unwrap(), REPLACEMENT);
            assert!(retained_shm.try_exists().unwrap());
            Some(&shm)
        }
    };
    let expected_rows = if let Some(affected) = affected {
        assert!(
            matches!(
                &result,
                Err(RuntimeError::Storage(StoreError::Storage(
                    StorageError::SidecarPresent { path }
                ))) if path.as_path() == affected
            ),
            "{result:?}"
        );
        assert!(fs::metadata(&wal).unwrap().len() > 32);
        assert!(shm.try_exists().unwrap());
        0
    } else {
        result.unwrap();
        assert!(!wal.try_exists().unwrap());
        assert!(!shm.try_exists().unwrap());
        1
    };

    // Inspect the main database after the SQLite connections have closed.
    // The copy keeps this check from using or changing the original WAL.
    let main_only = temp.path().join("main-only.sqlite");
    fs::copy(&path, &main_only).unwrap();
    let rows: i64 = Connection::open(main_only)
        .unwrap()
        .query_row(
            "SELECT count(*) FROM local_aliases WHERE alias = 'drain-probe'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(rows, expected_rows);
}
