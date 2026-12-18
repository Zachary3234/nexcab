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

use rusqlite::Connection;

pub use types::{
    ApplicantOperationRecord, Direction, EnrollmentError, GrantRef, GrantResult, GrantState,
    InviteMode, OperationView, PeerDialHints, PendingApplicantOperation, RelationRecord,
};

use crate::storage::open_database;

/// SQLite-backed enrollment authority store.
pub struct EnrollmentStore {
    connection: Connection,
}

impl EnrollmentStore {
    /// Opens and migrates the dedicated database at `path`.
    pub fn open(path: &Path) -> Result<Self, EnrollmentError> {
        let (connection, _) = open_database(path)?;
        connection.busy_timeout(Duration::from_secs(5))?;
        Ok(Self { connection })
    }

    /// Creates a store over an existing migrated connection (tests).
    pub fn from_connection(connection: Connection) -> Self {
        Self { connection }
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
