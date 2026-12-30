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
use std::sync::Arc;
#[cfg(test)]
use std::time::Duration;

use rusqlite::Connection;

pub use types::{
    ApplicantOperationRecord, Direction, EnrollmentError, GrantRef, GrantResult, GrantState,
    InviteMode, OperationView, PeerDialHints, PendingApplicantOperation, RelationRecord,
};

use crate::storage::scheduler::{Access, Database, Role, Scheduler, retry};
use crate::storage::{
    FileIdentity, TempPolicy, open_component_database, open_database, verify_write_preconditions,
};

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

impl EnrollmentStore {
    /// Starts one immediate write transaction after enforcing the ordinary
    /// connection preconditions and empty TEMP whitelist before every write.
    fn begin_write<'a>(
        connection: &'a mut Access<'_, &mut Connection>,
    ) -> Result<rusqlite::Transaction<'a>, EnrollmentError> {
        connection.check()?;
        Ok(connection.begin_immediate()?)
    }

    fn checked_writer(&mut self) -> Result<Access<'_, &mut Connection>, EnrollmentError> {
        let connection = self.database.write()?;
        verify_write_preconditions(&connection, TempPolicy::Empty)?;
        Ok(connection)
    }

    /// Opens the existing dedicated database at `path` after full preflight.
    pub fn open(path: &Path) -> Result<Self, EnrollmentError> {
        let (connection, _) = open_database(path)?;
        connection.busy_timeout(retry::DEFAULT_WAIT)?;
        Ok(Self::from_connection(connection))
    }

    /// Opens the database as an attached component connection that verifies
    /// the main preflight file object identity and full contract.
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

    /// Releases the underlying database file handle.
    ///
    /// The connection is replaced by an empty in-memory database so the file
    /// is no longer locked (important on Windows where deleting an open file is
    /// rejected). Calls after shutdown are not expected by daemon lifecycle.
    pub fn close(&mut self) -> Result<(), EnrollmentError> {
        self.database.release()?;
        Ok(())
    }
}

#[cfg(test)]
mod sql_busy_tests {
    use super::*;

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
