//! Durable directory snapshot store.
//!
//! The baseline table stores one full shared-directory snapshot per source node
//! as the encoded `directory.update` MessagePack message, together with the
//! source identity and snapshot version for queries. Snapshot BLOBs use the
//! persisted inner `{type, body}` encoding without the wire outer envelope.
//! Opening the store requires an existing complete v1 database validated by
//! [`crate::storage`]; fresh databases are created through the runtime staging
//! path.

use std::fmt;
use std::path::Path;

use nexcab_protocol::message::{DirectoryUpdate, MessageError, NodeMessage};
use rusqlite::{Connection, OptionalExtension, params};

use crate::storage::scheduler::{Database, Role};
use crate::storage::{
    DELETE_SNAPSHOT_SQL, SELECT_ALL_SNAPSHOTS_SQL, SELECT_SNAPSHOT_SQL, StorageError,
    UPSERT_SNAPSHOT_SQL, decode_snapshot, encode_snapshot, open_database,
    verify_write_preconditions,
};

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
    connection: Database,
    schema_version: u32,
}

impl DirectoryStore {
    /// Opens an existing complete v1 database after full preflight validation.
    pub fn open(path: &Path) -> Result<Self, StoreError> {
        let (connection, schema_version) = open_database(path)?;
        Ok(Self::from_connection(connection, schema_version))
    }

    /// Wraps an already validated standalone connection.
    pub fn from_connection(connection: Connection, schema_version: u32) -> Self {
        Self::from_database(
            Database::isolated(connection, Role::Directory),
            schema_version,
        )
    }

    pub(crate) fn from_database(connection: Database, schema_version: u32) -> Self {
        Self {
            connection,
            schema_version,
        }
    }

    /// Returns the schema version applied when the store was opened.
    pub fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// Closes the underlying SQLite connection and releases its resources.
    pub fn close(self) -> Result<(), StoreError> {
        self.connection.close().map_err(StoreError::Sqlite)
    }

    /// Replaces the stored snapshot for the source node identified by the update.
    ///
    /// Encoding and validation happen before the transaction, so invalid
    /// updates never change stored rows. The replacement is atomic.
    pub fn replace_snapshot(&mut self, update: &DirectoryUpdate) -> Result<(), StoreError> {
        let encoded = encode_snapshot(update)?;
        let version = i64::try_from(update.version).map_err(|_| StoreError::VersionOutOfRange {
            version: update.version,
        })?;
        let mut connection = self.connection.write()?;
        verify_write_preconditions(&connection)?;
        connection.check()?;
        let transaction = connection.begin_immediate()?;
        transaction.execute(
            UPSERT_SNAPSHOT_SQL,
            params![update.node_id, update.node_name, version, encoded],
        )?;
        transaction.commit()?;
        Ok(())
    }

    /// Loads the stored snapshot for one source node.
    pub fn load_snapshot(&self, node_id: &str) -> Result<Option<DirectoryUpdate>, StoreError> {
        let row = self
            .connection
            .read()?
            .query_row(SELECT_SNAPSHOT_SQL, params![node_id], |row| {
                Ok(SnapshotRow {
                    node_id: row.get(0)?,
                    node_name: row.get(1)?,
                    version: row.get(2)?,
                    snapshot: row.get(3)?,
                })
            })
            .optional()?;
        row.map(decode_row).transpose()
    }

    /// Loads every stored snapshot ordered by source node id.
    pub fn load_all(&self) -> Result<Vec<DirectoryUpdate>, StoreError> {
        let connection = self.connection.read()?;
        let mut statement = connection.prepare(SELECT_ALL_SNAPSHOTS_SQL)?;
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
        let mut connection = self.connection.write()?;
        verify_write_preconditions(&connection)?;
        connection.check()?;
        let tx = connection.begin_immediate()?;
        let deleted = tx.execute(DELETE_SNAPSHOT_SQL, params![node_id])?;
        tx.commit()?;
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
    let message = decode_snapshot(&row.snapshot)?;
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
