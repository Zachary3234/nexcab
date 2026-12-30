//! Enrollment, directed relation persistence, and authorization recovery.
//!
//! All mutations use SQLite `BEGIN IMMEDIATE` transactions so concurrent bind
//! attempts and confirm/revoke races serialize in the database. Pending
//! operations never produce active relations; token expiry only terminates
//! uncommitted operations, while committed operations remain recoverable with
//! the original applicant key.

mod addresses;
mod applicant;
mod codec;
mod invite;
mod issuer;
mod recovery;
pub(crate) mod reference;
mod relations;
mod types;

use std::path::Path;
use std::sync::{Arc, Mutex};
#[cfg(test)]
use std::time::Duration;

use rusqlite::Connection;

pub use types::{
    ApplicantOperationRecord, Direction, EnrollmentError, GrantRef, GrantResult, GrantState,
    InviteMode, OperationView, PeerDialHints, PendingApplicantOperation, RelationRecord,
};

use crate::storage::scheduler::{Access, Database, Role, Scheduler, Write, retry};
#[cfg(test)]
use crate::storage::{FileIdentity, open_component_database};
use crate::storage::{open_database, verify_write_preconditions};

pub(crate) struct BindRetry<'a> {
    pub(crate) shutdown: Option<&'a tokio::sync::watch::Receiver<bool>>,
}

impl BindRetry<'_> {
    pub(crate) fn stopped(&self) -> bool {
        self.shutdown
            .is_some_and(|rx| *rx.borrow() || rx.has_changed().is_err())
    }
}

/// SQLite-backed enrollment authority store.
pub struct EnrollmentStore {
    database: Database,
}

/// Snapshot access for runtime readers, or access to the original standalone store.
pub(crate) struct EnrollmentReader(ReadSource);

enum ReadSource {
    Attached(Database),
    Locked(Arc<Mutex<EnrollmentStore>>),
}

impl EnrollmentReader {
    pub(crate) fn new(store: &Arc<Mutex<EnrollmentStore>>) -> Self {
        let attached = store
            .lock()
            .ok()
            .and_then(|store| store.database.attached_reader());
        Self(attached.map_or_else(
            || ReadSource::Locked(Arc::clone(store)),
            ReadSource::Attached,
        ))
    }

    pub(crate) fn read<T>(
        &self,
        query: impl FnOnce(&Connection) -> Result<T, EnrollmentError>,
    ) -> Result<T, EnrollmentError> {
        let snapshot = |database: &Database| {
            let connection = database.read()?;
            query(&connection)
        };
        match &self.0 {
            ReadSource::Attached(database) => snapshot(database),
            ReadSource::Locked(store) => {
                let store = store.lock().map_err(|_| {
                    EnrollmentError::Conflict("enrollment store unavailable".into())
                })?;
                snapshot(&store.database)
            }
        }
    }
}

impl EnrollmentStore {
    /// Starts one immediate write transaction after enforcing the ordinary
    /// connection preconditions and empty TEMP whitelist before every write.
    fn begin_write<'a>(
        connection: &'a mut Access<'_, &mut Connection>,
    ) -> Result<Write<'a>, EnrollmentError> {
        connection.check()?;
        Ok(connection.begin_immediate()?)
    }

    fn checked_writer(&mut self) -> Result<Access<'_, &mut Connection>, EnrollmentError> {
        let connection = self.database.write()?;
        verify_write_preconditions(&connection)?;
        Ok(connection)
    }

    /// Opens the existing dedicated database at `path` after full preflight.
    pub fn open(path: &Path) -> Result<Self, EnrollmentError> {
        let (connection, _) = open_database(path)?;
        connection.busy_timeout(retry::DEFAULT_WAIT)?;
        Ok(Self::from_connection(connection))
    }

    pub(crate) fn attached(scheduler: &Arc<Scheduler>) -> Self {
        Self {
            database: Database::attached(scheduler, Role::Enrollment),
        }
    }

    #[cfg(test)]
    pub(crate) fn open_attached(
        path: &Path,
        expected: &FileIdentity,
        scheduler: &Arc<Scheduler>,
    ) -> Result<Self, EnrollmentError> {
        let (connection, _) = open_component_database(path, Some(expected))?;
        connection.busy_timeout(retry::DEFAULT_WAIT)?;
        Ok(Self {
            database: Database::new(connection, scheduler, Role::Enrollment),
        })
    }

    /// Creates a store over an existing migrated connection (tests).
    pub fn from_connection(connection: Connection) -> Self {
        Self {
            database: Database::isolated(connection, Role::Enrollment),
        }
    }

    /// Disables SQLite busy waiting before attachment to the node runtime.
    pub(crate) fn use_nonblocking_busy_policy(&self) -> Result<(), EnrollmentError> {
        self.database.use_nonblocking_busy_policy()?;
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn read_fault(&self) -> Arc<std::sync::atomic::AtomicBool> {
        Arc::clone(&self.database.read_busy)
    }

    #[cfg(test)]
    pub(crate) fn fail_reads_busy(&self, active: bool) {
        self.read_fault()
            .store(active, std::sync::atomic::Ordering::Release);
    }

    /// Retires the role handle and closes any standalone database.
    pub fn close(&mut self) -> Result<(), EnrollmentError> {
        self.database.release()?;
        Ok(())
    }
}

#[cfg(test)]
mod sql_busy_tests {
    use std::sync::mpsc;
    use std::thread;

    use super::*;
    use crate::config::NodeMode;
    use crate::enrollment::reference::{AliasAction, NodeResolution};
    use crate::node::NodeError;
    use crate::peer::{PeerDirectory, StorePeerDirectory};
    use crate::runtime::DaemonRuntime;
    use crate::storage::scheduler::{Refusal, refusal};

    #[test]
    fn runtime_enrollment_reads_see_committed_state_during_a_write() {
        let temp = tempfile::tempdir().unwrap();
        let home = temp.path().join("home");
        nexcab_platform::ensure_directory(&home, nexcab_platform::DirectoryPolicy::OwnerOnly)
            .unwrap();
        let config = home.join("config.toml");
        std::fs::write(
            &config,
            "[daemon]\nport = 0\nmode = \"passive\"\nlisten = [\"127.0.0.1\"]\ngateway = \"127.0.0.1:0\"\n",
        )
        .unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(config, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let mut runtime = DaemonRuntime::initialize(Some(&home)).unwrap();
        let nodes = runtime.nodes();
        let store = nodes.store();
        let peer = "b".repeat(64);
        let directory = StorePeerDirectory::new(
            Arc::clone(&store),
            nodes.node_id().to_owned(),
            NodeMode::Passive,
        );
        {
            let mut guard = store.lock().unwrap();
            let mut writer = guard.checked_writer().unwrap();
            let tx = EnrollmentStore::begin_write(&mut writer).unwrap();
            tx.execute(
                "INSERT INTO relations VALUES (?1, 'outbound', 'active', 1, 'grant', 'op')",
                [&peer],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO local_aliases VALUES (?1, 'previous-peer')",
                [&peer],
            )
            .unwrap();
            tx.execute(
                "INSERT INTO peer_dial_addresses VALUES (?1, '127.0.0.1:32100', 1)",
                [&peer],
            )
            .unwrap();
            tx.commit().unwrap();
        }

        let assert_view = |alias: &str, address: &str| {
            let list = nodes.node_list().unwrap();
            assert_eq!(list.len(), 1);
            assert_eq!(list[0].node_id, peer);
            assert_eq!(list[0].alias.as_deref(), Some(alias));
            assert_eq!(
                nodes.node_show(&peer).unwrap().alias.as_deref(),
                Some(alias)
            );
            assert_eq!(
                nodes.resolve_node_reference(alias).unwrap(),
                NodeResolution::Found(peer.clone())
            );
            assert_eq!(
                nodes.node_alias(alias, AliasAction::Show).unwrap(),
                (peer.clone(), Some(alias.to_owned()))
            );
            assert_eq!(nodes.node_address_list(&peer).unwrap().addresses, [address]);
            assert_eq!(
                directory.checked_peers().unwrap(),
                std::slice::from_ref(&peer)
            );
            let environment = directory.checked_environment(&peer).unwrap();
            assert!(environment.has_active_grant);
            assert_eq!(
                environment.addresses,
                [address.parse::<std::net::SocketAddr>().unwrap()]
            );
        };

        thread::scope(|scope| {
            let timeout = Duration::from_secs(3);
            let (begun, read_may_start) = mpsc::channel();
            let (release, commit) = mpsc::channel();
            let writer = scope.spawn({
                let store = &store;
                let peer = &peer;
                move || {
                    let mut guard = store.lock().unwrap();
                    let mut writer = guard.checked_writer().unwrap();
                    let tx = EnrollmentStore::begin_write(&mut writer).unwrap();
                    tx.execute(
                        "UPDATE local_aliases SET alias = 'next-peer' WHERE node_id = ?1",
                        [peer],
                    )
                    .unwrap();
                    tx.execute(
                        "UPDATE peer_dial_addresses SET addresses = '127.0.0.1:32101' WHERE peer = ?1",
                        [peer],
                    )
                    .unwrap();
                    begun.send(()).unwrap();
                    if commit.recv().is_ok() {
                        tx.commit().unwrap();
                    }
                }
            });
            read_may_start.recv_timeout(timeout).unwrap();
            let (finished, observed) = mpsc::channel();
            let assert_view = &assert_view;
            let nodes = &nodes;
            let peer = &peer;
            scope.spawn(move || {
                assert_view("previous-peer", "127.0.0.1:32100");
                let token = format!("v1:{peer}:{}:outbound:0:unused", "0".repeat(32));
                assert!(matches!(
                    nodes.link("127.0.0.1:0", &token, "SHA256:fixture"),
                    Err(NodeError::Expired)
                ));
                let _ = finished.send(());
            });
            let result = observed.recv_timeout(timeout);
            release.send(()).unwrap();
            writer.join().unwrap();
            result.expect("enrollment reads must finish before the write commits");
        });
        assert_view("next-peer", "127.0.0.1:32101");

        let fault = store.lock().unwrap().read_fault();
        fault.store(true, std::sync::atomic::Ordering::Release);
        assert!(
            directory
                .checked_environment(&peer)
                .unwrap_err()
                .is_sqlite_contention()
        );
        assert!(nodes.node_list().is_err());
        fault.store(false, std::sync::atomic::Ordering::Release);
        nodes.close_store().unwrap();
        assert!(matches!(
            directory.checked_peers(),
            Err(EnrollmentError::Storage(ref error)) if refusal(error) == Some(Refusal::Closed)
        ));
        assert!(nodes.node_list().is_err());
        runtime.shutdown().unwrap();
    }

    #[test]
    fn tcp_busy_policy_fails_revocation_without_mutation() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("enrollment.sqlite");
        crate::storage::create_database(&path, &"a".repeat(64)).expect("create database");
        let mut store = EnrollmentStore::open(&path).unwrap();
        let standalone_timeout: i64 = store
            .database
            .read()
            .unwrap()
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap();
        assert_eq!(standalone_timeout, 5000);
        store.fail_reads_busy(true);
        assert!(matches!(
            store.database.read(),
            Err(crate::storage::StorageError::Sqlite(ref error)) if retry::busy(error)
        ));
        store.fail_reads_busy(false);
        store.database.write().unwrap().execute("INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) VALUES ('peer', 'outbound', 'active', 1, 'grant', 'op')", []).unwrap();
        store.use_nonblocking_busy_policy().unwrap();
        let blocker = Connection::open(path).unwrap();
        blocker.execute_batch("BEGIN IMMEDIATE").unwrap();
        let start = std::time::Instant::now();
        let error = store
            .unlink("peer", Some(Direction::Outbound), 1)
            .unwrap_err();
        assert!(
            matches!(error, EnrollmentError::Sqlite(ref error) if error.sqlite_error_code() == Some(rusqlite::ErrorCode::DatabaseBusy))
        );
        assert!(start.elapsed() < Duration::from_millis(100));
        blocker.execute_batch("ROLLBACK").unwrap();
        let state: String = store
            .database
            .read()
            .unwrap()
            .query_row(
                "SELECT state FROM relations WHERE peer = 'peer'",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(state, "active");
        assert_eq!(
            store
                .unlink("peer", Some(Direction::Outbound), 1)
                .unwrap()
                .len(),
            1
        );
    }
}
