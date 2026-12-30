//! Local per-peer dial address overrides.
//!
//! Overrides live in their own `peer_dial_addresses` table so updating a dial
//! address never rewrites enrollment data: relations, peer keys, recorded
//! enrollment addresses, operation metadata and grant history stay untouched.
//! The table stores the canonical numeric `IP:port` addresses for one peer in
//! dial preference order, separated by commas.
//!
//! Updates run in one `BEGIN IMMEDIATE` transaction and require an active
//! relation for the peer. Any validation or SQLite failure rolls the whole
//! transaction back, leaving the previously committed addresses in place both
//! in the database and in every reader.

use rusqlite::{Connection, OptionalExtension, params};

use super::EnrollmentStore;
use super::types::EnrollmentError;

impl EnrollmentStore {
    /// Returns whether `peer` currently has at least one active relation.
    pub fn has_active_relation(&mut self, peer: &str) -> Result<bool, EnrollmentError> {
        let connection = self.database.read()?;
        Self::has_active_relation_at(&connection, peer)
    }

    pub(crate) fn has_active_relation_at(
        connection: &Connection,
        peer: &str,
    ) -> Result<bool, EnrollmentError> {
        let count: i64 = connection.query_row(
            "SELECT COUNT(*) FROM relations WHERE peer = ?1 AND state = 'active'",
            params![peer],
            |row| row.get(0),
        )?;
        Ok(count > 0)
    }

    /// Returns the committed local dial address override for `peer`.
    ///
    /// `None` means the enrollment addresses apply. Stored override entries
    /// are returned in preference order.
    pub fn peer_address_override(
        &mut self,
        peer: &str,
    ) -> Result<Option<Vec<String>>, EnrollmentError> {
        let connection = self.database.read()?;
        Self::peer_address_override_at(&connection, peer)
    }

    pub(crate) fn peer_address_override_at(
        connection: &Connection,
        peer: &str,
    ) -> Result<Option<Vec<String>>, EnrollmentError> {
        let row: Option<(String,)> = connection
            .query_row(
                "SELECT addresses FROM peer_dial_addresses WHERE peer = ?1",
                params![peer],
                |row| Ok((row.get(0)?,)),
            )
            .optional()?;
        Ok(row.map(|(text,)| {
            text.split(',')
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(str::to_owned)
                .collect()
        }))
    }

    /// Replaces the local dial address override for `peer` atomically.
    ///
    /// Requires an active relation for the peer (`EnrollmentError::NotFound`
    /// otherwise). The caller must pass already validated canonical addresses.
    /// A SQLite failure aborts the transaction and leaves the previous row
    /// untouched.
    pub fn set_peer_address_override(
        &mut self,
        peer: &str,
        addresses: &[String],
        now: u64,
    ) -> Result<(), EnrollmentError> {
        let mut connection = self.checked_writer()?;
        let tx = Self::begin_write(&mut connection)?;
        let active: i64 = tx.query_row(
            "SELECT COUNT(*) FROM relations WHERE peer = ?1 AND state = 'active'",
            params![peer],
            |row| row.get(0),
        )?;
        if active == 0 {
            return Err(EnrollmentError::NotFound);
        }
        tx.execute(
            "INSERT INTO peer_dial_addresses (peer, addresses, updated_at) VALUES (?1, ?2, ?3) \
             ON CONFLICT(peer) DO UPDATE SET addresses = excluded.addresses, updated_at = excluded.updated_at",
            params![peer, addresses.join(","), now as i64],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Removes the local dial address override for `peer`.
    ///
    /// Returns whether an override row existed. Requires an active relation
    /// for the peer (`EnrollmentError::NotFound` otherwise).
    pub fn clear_peer_address_override(&mut self, peer: &str) -> Result<bool, EnrollmentError> {
        let mut connection = self.checked_writer()?;
        let tx = Self::begin_write(&mut connection)?;
        let active: i64 = tx.query_row(
            "SELECT COUNT(*) FROM relations WHERE peer = ?1 AND state = 'active'",
            params![peer],
            |row| row.get(0),
        )?;
        if active == 0 {
            return Err(EnrollmentError::NotFound);
        }
        let removed = tx.execute(
            "DELETE FROM peer_dial_addresses WHERE peer = ?1",
            params![peer],
        )?;
        tx.commit()?;
        Ok(removed > 0)
    }
}

impl EnrollmentStore {
    /// Deletes the local dial address override for `peer` when no active
    /// relation remains for it.
    ///
    /// Callers must run inside the transaction that changed the relation
    /// state, so a failure here rolls the relation change back together with
    /// the cleanup and a committed change always carries its cleanup.
    pub(crate) fn clear_override_if_no_active_relation(
        tx: &rusqlite::Transaction<'_>,
        peer: &str,
    ) -> Result<(), EnrollmentError> {
        let active: i64 = tx.query_row(
            "SELECT COUNT(*) FROM relations WHERE peer = ?1 AND state = 'active'",
            params![peer],
            |row| row.get(0),
        )?;
        if active == 0 {
            tx.execute(
                "DELETE FROM peer_dial_addresses WHERE peer = ?1",
                params![peer],
            )?;
        }
        Ok(())
    }

    /// Returns the distinct peers referenced by relations of one operation.
    ///
    /// Used before bulk relation status updates to reconcile overrides for
    /// every peer whose last active edge may disappear in the transaction.
    pub(crate) fn operation_relation_peers(
        tx: &rusqlite::Transaction<'_>,
        operation_id: &str,
    ) -> Result<Vec<String>, EnrollmentError> {
        let mut statement = tx
            .prepare("SELECT DISTINCT peer FROM relations WHERE operation_id = ?1 ORDER BY peer")?;
        let rows = statement.query_map(params![operation_id], |row| row.get::<_, String>(0))?;
        let mut peers = Vec::new();
        for row in rows {
            peers.push(row?);
        }
        Ok(peers)
    }
}
