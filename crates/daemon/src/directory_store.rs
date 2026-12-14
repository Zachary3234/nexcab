//! Durable directory snapshot store.
//!
//! The baseline table stores one full shared-directory snapshot per source node
//! as the encoded `directory.update` MessagePack message, together with the
//! source identity and snapshot version for queries. Opening the store applies
//! the versioned SQLite migrations from [`crate::storage`]; the durable
//! roundtrip behavior is shared with the CAB-004 restart sample.

use std::fmt;
use std::path::Path;

use nexcab_protocol::node_message::{
    DirectoryUpdate, MessageError, NodeMessage, decode_message, encode_message,
};
use rusqlite::{Connection, OptionalExtension, params};

use crate::storage::{StorageError, open_database};

/// Failures while storing or loading directory snapshots.
#[derive(Debug)]
pub enum StoreError {
    /// SQLite operation failed.
    Sqlite(rusqlite::Error),
    /// Opening or migrating the database failed.
    Storage(StorageError),
    /// Snapshot message encoding or decoding failed.
    Codec(MessageError),
    /// The stored MessagePack value is not a `directory.update` message.
    UnexpectedMessage { kind: &'static str },
    /// Stored row metadata does not match the encoded snapshot payload.
    MetadataMismatch { node_id: String },
    /// Snapshot version exceeds the signed SQLite integer range.
    VersionOutOfRange { version: u64 },
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(error) => write!(formatter, "directory store SQLite error: {error}"),
            Self::Storage(error) => write!(formatter, "directory store storage error: {error}"),
            Self::Codec(error) => write!(formatter, "directory store codec error: {error}"),
            Self::UnexpectedMessage { kind } => {
                write!(
                    formatter,
                    "stored snapshot contains unexpected message {kind}"
                )
            }
            Self::MetadataMismatch { node_id } => write!(
                formatter,
                "stored snapshot metadata does not match encoded payload for node {node_id}"
            ),
            Self::VersionOutOfRange { version } => write!(
                formatter,
                "directory version {version} exceeds signed 64-bit SQLite integer range"
            ),
        }
    }
}

impl std::error::Error for StoreError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(error) => Some(error),
            Self::Storage(error) => Some(error),
            Self::Codec(error) => Some(error),
            _ => None,
        }
    }
}

impl From<rusqlite::Error> for StoreError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

impl From<MessageError> for StoreError {
    fn from(error: MessageError) -> Self {
        Self::Codec(error)
    }
}

impl From<StorageError> for StoreError {
    fn from(error: StorageError) -> Self {
        Self::Storage(error)
    }
}

/// Durable store for the latest directory snapshot of each source node.
#[derive(Debug)]
pub struct DirectoryStore {
    connection: Connection,
    schema_version: u32,
}

impl DirectoryStore {
    /// Opens or creates the SQLite database and applies pending schema migrations.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let (connection, schema_version) = open_database(path)?;
        Ok(Self {
            connection,
            schema_version,
        })
    }

    /// Returns the schema version applied when the store was opened.
    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Closes the underlying SQLite connection and releases its resources.
    pub fn close(self) -> Result<(), StoreError> {
        self.connection
            .close()
            .map_err(|(_, error)| StoreError::Sqlite(error))
    }

    /// Replaces the stored snapshot for the source node identified by the update.
    ///
    /// Encoding and validation happen before the transaction, so invalid
    /// updates never change stored rows. The replacement is atomic.
    pub fn replace_snapshot(&mut self, update: &DirectoryUpdate) -> Result<(), StoreError> {
        let encoded = encode_message(&NodeMessage::DirectoryUpdate(update.clone()))?;
        let version = i64::try_from(update.version).map_err(|_| StoreError::VersionOutOfRange {
            version: update.version,
        })?;
        let transaction = self.connection.transaction()?;
        transaction.execute(
            "INSERT INTO directory_snapshots (node_id, node_name, version, snapshot)
             VALUES (?1, ?2, ?3, ?4)
             ON CONFLICT(node_id) DO UPDATE SET
                 node_name = excluded.node_name,
                 version = excluded.version,
                 snapshot = excluded.snapshot",
            params![update.node_id, update.node_name, version, encoded],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Loads the stored snapshot for one source node.
    pub fn load_snapshot(&self, node_id: &str) -> Result<Option<DirectoryUpdate>, StoreError> {
        let row = self
            .connection
            .query_row(
                "SELECT node_id, node_name, version, snapshot
                 FROM directory_snapshots WHERE node_id = ?1",
                params![node_id],
                |row| {
                    Ok(SnapshotRow {
                        node_id: row.get(0)?,
                        node_name: row.get(1)?,
                        version: row.get(2)?,
                        snapshot: row.get(3)?,
                    })
                },
            )
            .optional()?;
        row.map(decode_row).transpose()
    }

    /// Loads every stored snapshot ordered by source node id.
    pub fn load_all(&self) -> Result<Vec<DirectoryUpdate>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT node_id, node_name, version, snapshot
             FROM directory_snapshots ORDER BY node_id",
        )?;
        let rows = statement.query_map([], |row| {
            Ok(SnapshotRow {
                node_id: row.get(0)?,
                node_name: row.get(1)?,
                version: row.get(2)?,
                snapshot: row.get(3)?,
            })
        })?;
        let mut snapshots = Vec::new();
        for row in rows {
            snapshots.push(decode_row(row?)?);
        }
        Ok(snapshots)
    }

    /// Removes one source node's stored snapshot; returns whether a row existed.
    pub fn remove_snapshot(&mut self, node_id: &str) -> Result<bool, StoreError> {
        let deleted = self.connection.execute(
            "DELETE FROM directory_snapshots WHERE node_id = ?1",
            params![node_id],
        )?;
        Ok(deleted > 0)
    }
}

#[derive(Debug)]
struct SnapshotRow {
    node_id: String,
    node_name: String,
    version: i64,
    snapshot: Vec<u8>,
}

fn decode_row(row: SnapshotRow) -> Result<DirectoryUpdate, StoreError> {
    let message = decode_message(&row.snapshot)?;
    let NodeMessage::DirectoryUpdate(update) = message else {
        return Err(StoreError::UnexpectedMessage {
            kind: message.kind(),
        });
    };
    let stored_version =
        u64::try_from(row.version).map_err(|_| StoreError::VersionOutOfRange { version: 0 })?;
    if update.node_id != row.node_id
        || update.node_name != row.node_name
        || update.version != stored_version
    {
        return Err(StoreError::MetadataMismatch {
            node_id: row.node_id,
        });
    }
    Ok(update)
}
