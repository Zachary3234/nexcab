//! Migration steps, ordered DDL, and the migration engine.

use rusqlite::{Connection, TransactionBehavior};

use super::StorageError;
use super::connection::{schema_version, verify_connection};
use super::contract::run_contract;

/// Schema version this build expects after running all migrations.
pub const SCHEMA_VERSION: u32 = 5;

/// One versioned migration step.
#[derive(Debug, Clone, Copy)]
pub struct Migration {
    /// Schema version produced by this migration; versions must be contiguous
    /// starting at 1.
    pub version: u32,
    /// Stable descriptive name for diagnostics.
    pub name: &'static str,
    /// SQL executed inside the migration transaction.
    pub sql: &'static str,
    /// Schema contract validated inside the transaction before the version bump
    /// and re-validated for already-versioned databases. Each production
    /// version must carry its own contract; engine-only test migrations use
    /// [`MigrationContract::None`].
    pub contract: MigrationContract,
}

/// Schema contract attached to a migration version.
#[derive(Debug, Clone, Copy)]
pub enum MigrationContract {
    /// No schema contract (migration engine ordering/rollback tests only).
    None,
    /// v1 dedicated database contract for `directory_snapshots`.
    DirectorySnapshotsV1,
    /// v2 contract adding enrollment, relation, invite, operation and
    /// tombstone tables while keeping the v1 directory snapshot contract.
    EnrollmentV2,
    /// v3 contract adding directory publication, watermark and projection
    /// tables while keeping the v1 and v2 contracts.
    DirectorySyncV3,
    /// v4 contract adding the local per-peer dial address override table while
    /// keeping the v1, v2 and v3 contracts.
    PeerAddressesV4,
    /// v5 contract adding the persistent TCP service mapping table while
    /// keeping the v1, v2, v3 and v4 contracts.
    TcpMappingsV5,
}

const INITIAL_SCHEMA_SQL: &str = "\
CREATE TABLE IF NOT EXISTS directory_snapshots (
    node_id TEXT PRIMARY KEY NOT NULL,
    node_name TEXT NOT NULL,
    version INTEGER NOT NULL,
    snapshot BLOB NOT NULL
)";

/// v2 DDL adding directed relations, invites, enrollment operations and
/// authorization tombstones. It is additive and leaves v1 directory data
/// untouched.
const ENROLLMENT_V2_SQL: &str = "\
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
)";

/// v3 DDL adding owner directory publications, per-source remote cache
/// watermarks and visible projections. It is additive and leaves v1/v2 data
/// untouched.
const DIRECTORY_SYNC_V3_SQL: &str = "\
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
)";

/// v4 DDL adding local per-peer dial address overrides. It is additive and
/// leaves enrollment relations, recorded addresses and v1-v3 data untouched.
const PEER_ADDRESSES_V4_SQL: &str = "\
CREATE TABLE peer_dial_addresses (
    peer TEXT PRIMARY KEY NOT NULL,
    addresses TEXT NOT NULL,
    updated_at INTEGER NOT NULL
)";

/// v5 DDL adding persistent TCP service mappings for remote `tcp_port`
/// entries. It is additive: v1-v4 tables and data are untouched, and the
/// composite primary key isolates mappings per source node and entry id while
/// the partial unique index keeps one port per row.
const TCP_MAPPINGS_V5_SQL: &str = "\
CREATE TABLE tcp_mappings (
    source_node_id TEXT NOT NULL,
    entry_id TEXT NOT NULL,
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

/// Ordered migrations applied to every daemon database.
pub const MIGRATIONS: &[Migration] = &[
    Migration {
        version: 1,
        name: "initial_directory_snapshots",
        sql: INITIAL_SCHEMA_SQL,
        contract: MigrationContract::DirectorySnapshotsV1,
    },
    Migration {
        version: 2,
        name: "enrollment_relations_v2",
        sql: ENROLLMENT_V2_SQL,
        contract: MigrationContract::EnrollmentV2,
    },
    Migration {
        version: 3,
        name: "directory_sync_v3",
        sql: DIRECTORY_SYNC_V3_SQL,
        contract: MigrationContract::DirectorySyncV3,
    },
    Migration {
        version: 4,
        name: "peer_dial_addresses_v4",
        sql: PEER_ADDRESSES_V4_SQL,
        contract: MigrationContract::PeerAddressesV4,
    },
    Migration {
        version: 5,
        name: "tcp_mappings_v5",
        sql: TCP_MAPPINGS_V5_SQL,
        contract: MigrationContract::TcpMappingsV5,
    },
];

/// Applies pending migrations in order, rolling back any failing migration.
///
/// `migrations` must contain a contiguous sequence of versions starting at 1.
/// The schema version and catalog are read inside a `BEGIN IMMEDIATE`
/// transaction; each pending migration executes and validates its contract
/// before the version bump is committed. Already-versioned databases run the
/// same contract validation without creating or altering any object.
///
/// Returns the resulting schema version.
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
