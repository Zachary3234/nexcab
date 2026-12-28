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
mod relations;
mod types;

use std::path::Path;
use std::time::Duration;

use rusqlite::{Connection, TransactionBehavior};

pub use types::{
    ApplicantOperationRecord, Direction, EnrollmentError, GrantRef, GrantResult, GrantState,
    InviteMode, OperationView, PeerDialHints, PendingApplicantOperation, RelationRecord,
};

use crate::storage::{
    FileIdentity, TempPolicy, open_component_database, open_database, verify_write_preconditions,
};

/// Only a failed BEGIN is eligible for another local binding attempt.
pub(crate) enum BindAttempt {
    Bound,
    Contended(EnrollmentError),
}

/// SQLite-backed enrollment authority store.
pub struct EnrollmentStore {
    connection: Connection,
}

impl EnrollmentStore {
    /// Starts one immediate write transaction after enforcing the ordinary
    /// connection preconditions and empty TEMP whitelist before every write.
    pub(super) fn begin_write(&mut self) -> Result<rusqlite::Transaction<'_>, EnrollmentError> {
        Ok(self
            .checked_writer()?
            .transaction_with_behavior(TransactionBehavior::Immediate)?)
    }

    fn checked_writer(&mut self) -> Result<&mut Connection, EnrollmentError> {
        verify_write_preconditions(&self.connection, TempPolicy::Empty)?;
        Ok(&mut self.connection)
    }

    /// Opens the existing dedicated database at `path` after full preflight.
    pub fn open(path: &Path) -> Result<Self, EnrollmentError> {
        let (connection, _) = open_database(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        Ok(Self { connection })
    }

    /// Opens the database as an attached component connection that verifies
    /// the main preflight file object identity and full contract.
    pub(crate) fn open_attached(
        path: &Path,
        expected: &FileIdentity,
    ) -> Result<Self, EnrollmentError> {
        let (connection, _) = open_component_database(path, Some(expected))?;
        connection.busy_timeout(Duration::from_secs(5))?;
        Ok(Self { connection })
    }

    /// Creates a store over an existing migrated connection (tests).
    pub fn from_connection(connection: Connection) -> Self {
        Self { connection }
    }

    /// Disables SQLite busy waiting before attachment to the node runtime.
    pub(crate) fn use_nonblocking_busy_policy(&self) -> Result<(), EnrollmentError> {
        self.connection.busy_timeout(Duration::ZERO)?;
        Ok(())
    }

    /// Releases the underlying database file handle.
    ///
    /// The connection is replaced by an empty in-memory database so the file
    /// is no longer locked (important on Windows where deleting an open file is
    /// rejected). Calls after shutdown are not expected by daemon lifecycle.
    pub fn close(&mut self) -> Result<(), EnrollmentError> {
        let replacement = Connection::open_in_memory()?;
        let old = std::mem::replace(&mut self.connection, replacement);
        drop(old);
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
            .connection
            .query_row("PRAGMA busy_timeout", [], |row| row.get(0))
            .unwrap();
        assert_eq!(standalone_timeout, 5000);
        store.connection.execute("INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) VALUES ('peer', 'outbound', 'active', 1, 'grant', 'op')", []).unwrap();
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
            .connection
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
