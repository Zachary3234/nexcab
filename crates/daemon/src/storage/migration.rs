//! Migration steps, ordered DDL, and the migration engine.

use rusqlite::{Connection, TransactionBehavior};

use super::StorageError;
use super::connection::{schema_version, verify_connection};
use super::contract::run_contract;

/// Schema version this build expects for the complete first-release database.
pub const SCHEMA_VERSION: u32 = 1;

/// SQLite application id marking a complete v1 NexCab database.
///
/// ASCII `NXCB` in the big-endian header field at offset 68.
pub const APPLICATION_ID: i32 = 0x4E58_4342;

/// One versioned migration step.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    /// Schema version produced by this migration; versions must be contiguous
    /// starting at 1.
    pub version: u32,
    /// Stable descriptive diagnostics name.
    pub name: &'static str,
    /// SQL executed inside the migration transaction.
    pub sql: &'static str,
    /// Schema contract validated inside the transaction before the version bump
    /// and re-validated for already-versioned databases. Engine-only test
    /// migrations use [`MigrationContract::None`].
    pub contract: MigrationContract,
}

/// Schema contract attached to a migration version.
#[derive(Debug, Clone, Copy)]
pub enum MigrationContract {
    /// No schema contract (migration engine ordering/rollback tests only).
    None,
    /// Complete v1 dedicated database contract with all 13 tables, fixed DDL
    /// templates, index metadata, and identity and alias data invariants.
    FullV1,
}

/// Complete v1 DDL for a new first-release database.
///
/// `CREATE TABLE` statements are unconditional because this script is only
/// executed while creating a new, exclusively owned database file.
pub(crate) const FULL_V1_DDL: &str = "\
CREATE TABLE local_identity (
    node_id TEXT PRIMARY KEY NOT NULL
);
CREATE TABLE local_aliases (
    node_id TEXT PRIMARY KEY NOT NULL,
    alias TEXT NOT NULL
);
CREATE UNIQUE INDEX local_aliases_alias_unique ON local_aliases(alias COLLATE NOCASE);
CREATE TABLE directory_snapshots (
    node_id TEXT PRIMARY KEY NOT NULL,
    node_name TEXT NOT NULL,
    version INTEGER NOT NULL,
    snapshot BLOB NOT NULL
);
CREATE TABLE peers (
    node_id TEXT PRIMARY KEY NOT NULL,
    key TEXT NOT NULL,
    name TEXT NOT NULL,
    addresses TEXT NOT NULL
);
CREATE TABLE relations (
    peer TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('outbound', 'inbound')),
    state TEXT NOT NULL CHECK (state IN ('pending', 'active', 'offline', 'revoked', 'expired', 'superseded')),
    epoch INTEGER NOT NULL CHECK (epoch >= 0),
    grant_id TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    PRIMARY KEY (peer, direction)
);
CREATE TABLE invites (
    nonce_hash TEXT PRIMARY KEY NOT NULL,
    mode TEXT NOT NULL CHECK (mode IN ('outbound', 'mutual')),
    expires_at INTEGER NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'consumed', 'expired')),
    applicant TEXT,
    operation_id TEXT
);
CREATE TABLE enrollment_operations (
    id TEXT PRIMARY KEY NOT NULL,
    applicant TEXT NOT NULL,
    applicant_key TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending', 'committed', 'revoked', 'expired', 'superseded')),
    mode TEXT NOT NULL CHECK (mode IN ('outbound', 'mutual')),
    grants TEXT NOT NULL,
    result TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE grant_tombstones (
    grant_id TEXT PRIMARY KEY NOT NULL,
    caller TEXT NOT NULL,
    owner TEXT NOT NULL,
    operation_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('revoked', 'expired', 'superseded'))
);
CREATE TABLE local_directory_publications (
    node_id TEXT PRIMARY KEY NOT NULL,
    version INTEGER NOT NULL CHECK (version >= 1),
    digest TEXT NOT NULL,
    snapshot BLOB NOT NULL
);
CREATE TABLE remote_directory_watermarks (
    source_node_id TEXT PRIMARY KEY NOT NULL,
    version INTEGER NOT NULL CHECK (version >= 1),
    digest TEXT NOT NULL
);
CREATE TABLE remote_directory_projections (
    source_node_id TEXT PRIMARY KEY NOT NULL,
    node_name TEXT NOT NULL,
    version INTEGER NOT NULL CHECK (version >= 1),
    grant_id TEXT NOT NULL,
    snapshot BLOB NOT NULL
);
CREATE TABLE peer_dial_addresses (
    peer TEXT PRIMARY KEY NOT NULL,
    addresses TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE tcp_mappings (
    source_node_id TEXT NOT NULL,
    entry_id TEXT NOT NULL,
    grant_id TEXT NOT NULL,
    assigned_port INTEGER,
    mode TEXT NOT NULL CHECK (mode IN ('auto', 'manual')),
    state TEXT NOT NULL CHECK (state IN ('active', 'unallocated', 'conflict')),
    last_error TEXT,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (source_node_id, entry_id),
    CHECK (assigned_port IS NULL OR (assigned_port >= 1 AND assigned_port <= 65535)),
    CHECK (mode = 'auto' OR assigned_port IS NOT NULL),
    CHECK ((state = 'unallocated') = (assigned_port IS NULL))
);
CREATE UNIQUE INDEX tcp_mappings_port_unique
    ON tcp_mappings (assigned_port) WHERE assigned_port IS NOT NULL";

/// Ordered migrations for the dedicated daemon database.
///
/// Version 1 is the complete first-release schema. The migration engine keeps
/// its transaction, ordering, rollback and test-only successor support for
/// later versions.
pub const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "complete_v1",
    sql: FULL_V1_DDL,
    contract: MigrationContract::FullV1,
}];

/// Applies pending migrations in order, rolling back any failing migration.
///
/// `migrations` must contain a contiguous sequence of versions starting at 1.
/// Each pending migration executes and validates its contract before the
/// version bump commits. Already-versioned databases run the same contract
/// validation without creating or altering any object.
pub fn migrate(connection: &mut Connection, migrations: &[Migration]) -> Result<u32, StorageError> {
    verify_connection(connection)?;

    let mut expected = 1u32;
    for migration in migrations {
        if migration.version != expected {
            return Err(StorageError::InvalidMigrationSequence {
                version: migration.version,
                expected,
            });
        }
        expected += 1;
    }
    let latest = expected - 1;

    loop {
        let transaction = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let current = schema_version(&transaction)?;
        if current > latest {
            return Err(StorageError::UnsupportedSchemaVersion {
                found: current,
                supported: latest,
            });
        }
        if current == latest {
            for migration in migrations.iter().filter(|item| item.version <= current) {
                run_contract(&transaction, migration.contract)?;
            }
            transaction.commit()?;
            return Ok(current);
        }
        let next_version = current + 1;
        let Some(migration) = migrations.iter().find(|item| item.version == next_version) else {
            return Err(StorageError::InvalidMigrationSequence {
                version: next_version,
                expected: latest,
            });
        };
        transaction.execute_batch(migration.sql).map_err(|source| {
            StorageError::MigrationFailed {
                version: migration.version,
                name: migration.name,
                source,
            }
        })?;
        run_contract(&transaction, migration.contract)?;
        transaction
            .execute_batch(&format!("PRAGMA user_version = {};", migration.version))
            .map_err(|source| StorageError::MigrationFailed {
                version: migration.version,
                name: migration.name,
                source,
            })?;
        transaction.commit()?;
        // The contract was validated inside the same transaction before the
        // version bump; do not run any rejecting check after the commit.
        if migration.version == latest {
            return Ok(latest);
        }
    }
}
