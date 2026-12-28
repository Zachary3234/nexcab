//! Persistent TCP service mappings and automatic port-pool allocation.
//!
//! The `tcp_mappings` table in complete v1 is the local authority for the
//! loopback ports assigned to remote `tcp_port` entries. Rows are keyed by
//! `(source_node_id, entry_id)`: two owner nodes that publish the same entry id
//! or display name never merge, and the table stores no display name, group,
//! health state or `upstream` address. The partial unique index
//! `tcp_mappings_port_unique` keeps at most one row per non-NULL assigned port.
//!
//! Automatic allocation walks the inclusive `tcp_pool` range in ascending
//! order, skipping ports already owned by a row or rejected by the
//! [`PortBinder`], and never preempts, renumbers or allocates outside the pool.
//! The caller (the single mapping coordinator) serialises every call; the
//! unique index and the binder itself are the second line of defence.
//!
//! A bind attempt returns a handle that owns the bound loopback sockets. On
//! success the same handle is handed back unchanged in
//! [`AutoAllocation::Bound`] and the caller must not bind that port again. On
//! any failure (SQLite error, commit failure, unique conflict) the handle is
//! dropped before returning, so the port is released and no partial mapping
//! row remains.

use std::collections::BTreeSet;
use std::fmt;

use rusqlite::{Connection, OptionalExtension, Transaction, TransactionBehavior, params};

use crate::runtime::config::TcpPool;
use crate::storage::scheduler::{self, Database, Refusal};
use crate::storage::{StorageError, TempPolicy, verify_write_preconditions};

/// Diagnostic code written to `last_error` when the pool cannot satisfy a
/// mapping: every candidate port is already assigned or cannot be bound.
pub const ERROR_POOL_EXHAUSTED: &str = "pool_exhausted";

/// Diagnostic code written to `last_error` when a candidate or historical port
/// is already occupied by another socket.
pub const ERROR_PORT_IN_USE: &str = "port_in_use";

/// Diagnostic code written to `last_error` for any other bind failure.
pub const ERROR_BIND_FAILED: &str = "bind_failed";

const SELECT_MAPPING_SQL: &str = "\
SELECT source_node_id, entry_id, assigned_port, mode, state, last_error, updated_at \
FROM tcp_mappings WHERE source_node_id = ?1 AND entry_id = ?2";

const SELECT_ALL_MAPPINGS_SQL: &str = "\
SELECT source_node_id, entry_id, assigned_port, mode, state, last_error, updated_at \
FROM tcp_mappings ORDER BY source_node_id, entry_id";

const UPSERT_MAPPING_SQL: &str = "\
INSERT INTO tcp_mappings \
    (source_node_id, entry_id, assigned_port, mode, state, last_error, updated_at) \
VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7) \
ON CONFLICT(source_node_id, entry_id) DO UPDATE SET \
    assigned_port = excluded.assigned_port, \
    mode = excluded.mode, \
    state = excluded.state, \
    last_error = excluded.last_error, \
    updated_at = excluded.updated_at";

/// How a mapping's port was chosen.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingMode {
    /// Allocated automatically from `[daemon].tcp_pool`.
    Auto,
    /// Explicitly chosen by the user; may lie outside `tcp_pool`.
    Manual,
}

impl MappingMode {
    /// Canonical text stored in SQLite.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Manual => "manual",
        }
    }

    /// Parses the stored text; `None` for values outside the CHECK set.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "auto" => Some(Self::Auto),
            "manual" => Some(Self::Manual),
            _ => None,
        }
    }
}

/// Lifecycle state of one mapping row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MappingState {
    /// A port is assigned and bound by the owning listener handle.
    Active,
    /// No port is assigned (`assigned_port` is NULL), e.g. `pool_exhausted`.
    Unallocated,
    /// A historical port is retained but could not be bound; never renumbered.
    Conflict,
}

impl MappingState {
    /// Canonical text stored in SQLite.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Unallocated => "unallocated",
            Self::Conflict => "conflict",
        }
    }

    /// Parses the stored text; `None` for values outside the CHECK set.
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "active" => Some(Self::Active),
            "unallocated" => Some(Self::Unallocated),
            "conflict" => Some(Self::Conflict),
            _ => None,
        }
    }
}

/// One persisted TCP service mapping row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpMapping {
    /// Owner node id (64 lowercase hex characters).
    pub source_node_id: String,
    /// Entry id inside the owner's service directory.
    pub entry_id: String,
    /// Local loopback port; `None` only for `unallocated` rows.
    pub assigned_port: Option<u16>,
    /// Automatic or manual allocation mode.
    pub mode: MappingMode,
    /// Current state of the mapping.
    pub state: MappingState,
    /// Bounded short diagnostic code (`pool_exhausted`, `port_in_use`,
    /// `bind_failed`), never an address or upstream.
    pub last_error: Option<String>,
    /// Unix epoch seconds of the last mapping change (diagnostic only).
    pub updated_at: i64,
}

/// Failures while reading or writing TCP mapping rows.
#[derive(Debug)]
pub enum TcpMappingError {
    /// SQLite operation failed; the enclosing transaction was rolled back.
    Sqlite(rusqlite::Error),
    /// Transaction preconditions (connection/TEMP schema) were not satisfied.
    Preconditions(String),
    /// A stored row could not be decoded (value outside the schema contract).
    InvalidRow {
        /// Source node id of the offending row.
        source_node_id: String,
        /// Entry id of the offending row.
        entry_id: String,
        /// Field that failed validation.
        reason: String,
    },
}

impl fmt::Display for TcpMappingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Sqlite(error) => write!(formatter, "tcp mapping SQLite error: {error}"),
            Self::Preconditions(reason) => {
                write!(
                    formatter,
                    "tcp mapping transaction preconditions failed: {reason}"
                )
            }
            Self::InvalidRow {
                source_node_id,
                entry_id,
                reason,
            } => write!(
                formatter,
                "tcp mapping row ({source_node_id}, {entry_id}) is invalid: {reason}"
            ),
        }
    }
}

impl std::error::Error for TcpMappingError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Sqlite(error) => Some(error),
            Self::Preconditions(_) | Self::InvalidRow { .. } => None,
        }
    }
}

impl From<rusqlite::Error> for TcpMappingError {
    fn from(error: rusqlite::Error) -> Self {
        Self::Sqlite(error)
    }
}

/// Why one candidate port could not be bound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortBindFailure {
    /// `127.0.0.1:p` or `[::1]:p` is occupied by another socket.
    InUse,
    /// Any other bind failure (permissions, unsupported address family, ...).
    Failed,
}

impl PortBindFailure {
    /// Short diagnostic code stored in `last_error`.
    pub fn diagnostic_code(self) -> &'static str {
        match self {
            Self::InUse => ERROR_PORT_IN_USE,
            Self::Failed => ERROR_BIND_FAILED,
        }
    }
}

/// Port-binding side of the mapping coordinator.
///
/// The TCP listener task implements this trait with real loopback listeners
/// (`127.0.0.1:p`, then best effort `[::1]:p`); allocator tests replace it
/// with a deterministic double.
pub trait PortBinder {
    /// Owner of the loopback sockets bound for one port. Dropping the handle
    /// must close every socket bound for that port and release the port.
    type Handle;

    /// Attempts to bind the loopback listeners for exactly one candidate port.
    ///
    /// One call is one bind attempt for this port: the binder must not retry
    /// internally and must not fall back to another port. `Ok(handle)` means
    /// the port is exclusively owned by that handle; `Err` means nothing
    /// stays bound.
    fn bind_loopback(&mut self, port: u16) -> Result<Self::Handle, PortBindFailure>;
}

/// Result of applying the automatic allocation rules to one mapping.
#[derive(Debug)]
pub enum AutoAllocation<H> {
    /// The mapping is `active` on `mapping.assigned_port`, and `handle` is the
    /// very handle returned by the bind attempt for that port. The caller
    /// takes over the handle unchanged and must not bind the port again.
    Bound {
        /// Persisted row.
        mapping: TcpMapping,
        /// Listener handle owning the bound port.
        handle: H,
    },
    /// No listener exists: either `unallocated` (`pool_exhausted`) or a
    /// historical `conflict` that keeps its original `assigned_port`.
    Unbound {
        /// Persisted row.
        mapping: TcpMapping,
    },
    /// An existing `active`, `conflict` or `manual` row was left untouched;
    /// no bind attempt was made, or the row was renumbered while binding and
    /// the current stored row is reported instead of a stale state.
    Unchanged {
        /// Existing row as stored.
        mapping: TcpMapping,
    },
    /// The row was deleted while binding; no mapping state is reported and any
    /// bound handle has already been released.
    Removed {
        /// Source node id of the deleted row.
        source_node_id: String,
        /// Entry id of the deleted row.
        entry_id: String,
    },
}

/// Per-row result of a batch restore or retry sweep.
///
/// Batch sweeps never discard handles of already committed rows when a later
/// row fails: every row is reported individually and `Failed` carries no
/// handle (a handle bound for the failed row is released before returning).
#[derive(Debug)]
pub enum RowOutcome<H> {
    /// The row was bound and committed as `active`; `handle` is handed over.
    Bound {
        /// Persisted row.
        mapping: TcpMapping,
        /// Listener handle owning the bound port.
        handle: H,
    },
    /// The row was persisted without a handle (`unallocated` or `conflict`).
    Unbound {
        /// Persisted row.
        mapping: TcpMapping,
    },
    /// The row operation failed and its transaction was rolled back; no
    /// mapping change was committed and any bound handle was released.
    Failed {
        /// Source node id of the failed row.
        source_node_id: String,
        /// Entry id of the failed row.
        entry_id: String,
        /// Failure reported for this row only.
        error: TcpMappingError,
    },
}

pub(super) enum MappingDb<'a> {
    Raw(&'a mut Connection),
    Scheduled {
        database: &'a mut Database,
        closed: bool,
    },
}

impl<'a> MappingDb<'a> {
    pub(super) fn scheduled(database: &'a mut Database) -> Self {
        Self::Scheduled {
            database,
            closed: false,
        }
    }

    pub(super) fn refused_closed(&self) -> bool {
        matches!(self, Self::Scheduled { closed: true, .. })
    }

    fn read<T>(
        &mut self,
        operation: impl FnOnce(&Connection) -> Result<T, TcpMappingError>,
    ) -> Result<T, TcpMappingError> {
        match self {
            Self::Raw(connection) => operation(connection),
            Self::Scheduled { database, closed } => {
                let access = database
                    .read()
                    .map_err(|error| scheduling_error(error, None, closed))?;
                operation(&access)
            }
        }
    }

    fn write<T, E: From<TcpMappingError>>(
        &mut self,
        operation: impl FnOnce(Transaction<'_>) -> Result<T, E>,
    ) -> Result<T, E> {
        let (database, closed) = match self {
            Self::Raw(connection) => {
                check_write_preconditions(connection)?;
                let transaction = connection
                    .transaction_with_behavior(TransactionBehavior::Immediate)
                    .map_err(TcpMappingError::from)?;
                return operation(transaction);
            }
            Self::Scheduled { database, closed } => (database, closed),
        };
        scheduler::retry::mapping_write(
            database,
            |error, previous| scheduling_error(error, previous, closed),
            operation,
        )
    }
}

fn scheduling_error(
    error: StorageError,
    last_busy: Option<rusqlite::Error>,
    closed: &mut bool,
) -> TcpMappingError {
    let refusal = scheduler::refusal(&error);
    *closed |= refusal == Some(Refusal::Closed);
    match (refusal, last_busy) {
        (Some(Refusal::Closed | Refusal::Timeout | Refusal::Expired), Some(busy)) => {
            TcpMappingError::Sqlite(busy)
        }
        _ => TcpMappingError::Preconditions(error.to_string()),
    }
}

fn check_write_preconditions(connection: &Connection) -> Result<(), TcpMappingError> {
    verify_write_preconditions(connection, TempPolicy::TcpFence)
        .map_err(|error| TcpMappingError::Preconditions(error.to_string()))
}

/// Loads every mapping row ordered by `(source_node_id, entry_id)`.
pub fn load_all_mappings(connection: &Connection) -> Result<Vec<TcpMapping>, TcpMappingError> {
    let mut statement = connection.prepare(SELECT_ALL_MAPPINGS_SQL)?;
    let rows = statement.query_map([], decode_row_columns)?;
    let mut mappings = Vec::new();
    for row in rows {
        mappings.push(decode_row(row?)?);
    }
    Ok(mappings)
}

/// Loads one mapping row, or `None` when the key has no row.
pub fn load_mapping(
    connection: &Connection,
    source_node_id: &str,
    entry_id: &str,
) -> Result<Option<TcpMapping>, TcpMappingError> {
    let row = connection
        .query_row(
            SELECT_MAPPING_SQL,
            params![source_node_id, entry_id],
            decode_row_columns,
        )
        .optional()?;
    row.map(decode_row).transpose()
}

/// Deletes one mapping row; returns whether a row existed.
pub fn remove_mapping(
    connection: &mut Connection,
    source_node_id: &str,
    entry_id: &str,
) -> Result<bool, TcpMappingError> {
    remove_mapping_with(&mut MappingDb::Raw(connection), source_node_id, entry_id)
}

pub(super) fn remove_mapping_with(
    database: &mut MappingDb<'_>,
    source_node_id: &str,
    entry_id: &str,
) -> Result<bool, TcpMappingError> {
    database.write(|transaction| {
        let removed = transaction.execute(
            "DELETE FROM tcp_mappings WHERE source_node_id = ?1 AND entry_id = ?2",
            params![source_node_id, entry_id],
        )?;
        transaction.commit()?;
        Ok(removed > 0)
    })
}

/// Writes one mapping row as-is inside its own `BEGIN IMMEDIATE` transaction.
///
/// Low-level maintenance helper for explicit maintenance paths (for example a
/// manual port row); automatic allocation goes through [`allocate_auto`],
/// [`rebind_mapping`], [`restore_all`] and [`retry_unallocated`] so bind
/// attempts and row changes stay ordered.
pub fn upsert_mapping(
    connection: &mut Connection,
    mapping: &TcpMapping,
) -> Result<(), TcpMappingError> {
    MappingDb::Raw(connection).write(|transaction| {
        write_mapping_row(&transaction, mapping)?;
        transaction.commit()?;
        Ok(())
    })
}

/// Auto-allocates the port for a newly discovered `(source_node_id, entry_id)`.
///
/// An existing `active`, `conflict` or `manual` row is returned unchanged in
/// [`AutoAllocation::Unchanged`] without any bind attempt (no re-binding, no
/// renumbering, unaffected by `tcp_pool` changes). An existing `unallocated`
/// row gets one bounded candidate pass over the current pool.
pub fn allocate_auto<B: PortBinder>(
    connection: &mut Connection,
    binder: &mut B,
    pool: TcpPool,
    source_node_id: &str,
    entry_id: &str,
    now: i64,
) -> Result<AutoAllocation<B::Handle>, TcpMappingError> {
    allocate_auto_with(
        &mut MappingDb::Raw(connection),
        binder,
        pool,
        source_node_id,
        entry_id,
        now,
    )
}

pub(super) fn allocate_auto_with<B: PortBinder>(
    database: &mut MappingDb<'_>,
    binder: &mut B,
    pool: TcpPool,
    source_node_id: &str,
    entry_id: &str,
    now: i64,
) -> Result<AutoAllocation<B::Handle>, TcpMappingError> {
    if let Some(existing) =
        database.read(|connection| load_mapping(connection, source_node_id, entry_id))?
    {
        if existing.assigned_port.is_some() || existing.mode == MappingMode::Manual {
            return Ok(AutoAllocation::Unchanged { mapping: existing });
        }
        return allocate_candidates(
            database,
            binder,
            pool,
            source_node_id,
            entry_id,
            now,
            CandidateMode::Retry,
        );
    }
    allocate_candidates(
        database,
        binder,
        pool,
        source_node_id,
        entry_id,
        now,
        CandidateMode::Create,
    )
}

/// Restores or retries one existing mapping row.
///
/// A row with a historical `assigned_port` (whatever its mode) only ever
/// re-binds that same port: success clears `last_error` and sets `active`,
/// failure keeps the port and records `conflict` with the failure code, never
/// a different port. An `unallocated` row gets one bounded candidate pass over
/// the current pool. A missing row follows the fresh automatic allocation
/// rules.
pub fn rebind_mapping<B: PortBinder>(
    connection: &mut Connection,
    binder: &mut B,
    pool: TcpPool,
    source_node_id: &str,
    entry_id: &str,
    now: i64,
) -> Result<AutoAllocation<B::Handle>, TcpMappingError> {
    rebind_mapping_with(
        &mut MappingDb::Raw(connection),
        binder,
        pool,
        source_node_id,
        entry_id,
        now,
    )
}

pub(super) fn rebind_mapping_with<B: PortBinder>(
    database: &mut MappingDb<'_>,
    binder: &mut B,
    pool: TcpPool,
    source_node_id: &str,
    entry_id: &str,
    now: i64,
) -> Result<AutoAllocation<B::Handle>, TcpMappingError> {
    let Some(existing) =
        database.read(|connection| load_mapping(connection, source_node_id, entry_id))?
    else {
        return allocate_candidates(
            database,
            binder,
            pool,
            source_node_id,
            entry_id,
            now,
            CandidateMode::Create,
        );
    };
    rebind_existing_mapping(database, binder, pool, existing, now)
}

/// Re-binds or retries one row that is already known to exist.
///
/// This path never creates a mapping: a row with a historical `assigned_port`
/// only re-binds that same port, and an `unallocated` row gets one bounded
/// candidate pass in [`CandidateMode::Retry`] (update-only; a row deleted
/// during the pass yields [`AutoAllocation::Removed`]).
fn rebind_existing_mapping<B: PortBinder>(
    database: &mut MappingDb<'_>,
    binder: &mut B,
    pool: TcpPool,
    existing: TcpMapping,
    now: i64,
) -> Result<AutoAllocation<B::Handle>, TcpMappingError> {
    let Some(port) = existing.assigned_port else {
        return allocate_candidates(
            database,
            binder,
            pool,
            &existing.source_node_id,
            &existing.entry_id,
            now,
            CandidateMode::Retry,
        );
    };
    let mut mapping = existing.clone();
    match binder.bind_loopback(port) {
        Ok(handle) => {
            mapping.state = MappingState::Active;
            mapping.last_error = None;
            mapping.updated_at = now;
            match persist_rebind_state(database, &mapping) {
                Ok(PersistRebind::Updated) => Ok(AutoAllocation::Bound { mapping, handle }),
                Ok(PersistRebind::Renumbered(existing)) => {
                    drop(handle);
                    Ok(AutoAllocation::Unchanged { mapping: existing })
                }
                Ok(PersistRebind::Missing) => {
                    drop(handle);
                    Ok(AutoAllocation::Removed {
                        source_node_id: mapping.source_node_id,
                        entry_id: mapping.entry_id,
                    })
                }
                Err(error) => {
                    drop(handle);
                    Err(error)
                }
            }
        }
        Err(failure) => {
            mapping.state = MappingState::Conflict;
            mapping.last_error = Some(failure.diagnostic_code().to_owned());
            mapping.updated_at = now;
            match persist_rebind_state(database, &mapping)? {
                PersistRebind::Updated => Ok(AutoAllocation::Unbound { mapping }),
                PersistRebind::Renumbered(existing) => {
                    Ok(AutoAllocation::Unchanged { mapping: existing })
                }
                PersistRebind::Missing => Ok(AutoAllocation::Removed {
                    source_node_id: mapping.source_node_id,
                    entry_id: mapping.entry_id,
                }),
            }
        }
    }
}

/// Startup restore of every persisted mapping row, one bounded pass each.
///
/// Rows are processed in `(source_node_id, entry_id)` order with the same
/// re-bind rules as [`rebind_mapping`], but restore-only: every key is read
/// again right before its own restore and a key whose row disappeared after
/// the key snapshot is skipped with zero bind attempts and no outcome. A
/// deleted key never falls back to fresh automatic creation. A read or write
/// failure on one row is reported in its [`RowOutcome::Failed`] entry and
/// never discards handles already returned for earlier committed rows. A row
/// deleted while its own bind runs is skipped without emitting a fabricated
/// outcome. `Err` is returned only when the row keys cannot be loaded at all,
/// before any bind attempt.
pub fn restore_all<B: PortBinder>(
    connection: &mut Connection,
    binder: &mut B,
    pool: TcpPool,
    now: i64,
) -> Result<Vec<RowOutcome<B::Handle>>, TcpMappingError> {
    restore_all_with(&mut MappingDb::Raw(connection), binder, pool, now)
}

pub(super) fn restore_all_with<B: PortBinder>(
    database: &mut MappingDb<'_>,
    binder: &mut B,
    pool: TcpPool,
    now: i64,
) -> Result<Vec<RowOutcome<B::Handle>>, TcpMappingError> {
    let keys = database.read(load_keys)?;
    let mut outcomes = Vec::with_capacity(keys.len());
    for (source_node_id, entry_id) in keys {
        let existing = match database
            .read(|connection| load_mapping(connection, &source_node_id, &entry_id))
        {
            Ok(Some(existing)) => existing,
            // The row is gone by the time its turn comes: restore-only means
            // skipping it without attempting any bind.
            Ok(None) => continue,
            Err(error) => {
                outcomes.push(RowOutcome::Failed {
                    source_node_id,
                    entry_id,
                    error,
                });
                continue;
            }
        };
        match rebind_existing_mapping(database, binder, pool, existing, now) {
            Ok(AutoAllocation::Bound { mapping, handle }) => {
                outcomes.push(RowOutcome::Bound { mapping, handle });
            }
            Ok(AutoAllocation::Unbound { mapping }) | Ok(AutoAllocation::Unchanged { mapping }) => {
                outcomes.push(RowOutcome::Unbound { mapping });
            }
            // The row disappeared during its own rebind: nothing to report and
            // no fabricated mapping state is emitted.
            Ok(AutoAllocation::Removed { .. }) => continue,
            Err(error) => outcomes.push(RowOutcome::Failed {
                source_node_id,
                entry_id,
                error,
            }),
        }
    }
    Ok(outcomes)
}

/// Bounded retry sweep for `unallocated` rows after a port was released or a
/// directory manifest changed.
///
/// Only `unallocated` rows get one candidate pass each; `active`, `conflict`
/// and `manual` rows are not touched and never re-bound. As in
/// [`restore_all`], a failing row is reported individually and never discards
/// handles of rows that already committed.
pub fn retry_unallocated<B: PortBinder>(
    connection: &mut Connection,
    binder: &mut B,
    pool: TcpPool,
    now: i64,
) -> Result<Vec<RowOutcome<B::Handle>>, TcpMappingError> {
    retry_unallocated_with(&mut MappingDb::Raw(connection), binder, pool, now)
}

pub(super) fn retry_unallocated_with<B: PortBinder>(
    database: &mut MappingDb<'_>,
    binder: &mut B,
    pool: TcpPool,
    now: i64,
) -> Result<Vec<RowOutcome<B::Handle>>, TcpMappingError> {
    let keys = database.read(load_keys)?;
    let mut outcomes = Vec::new();
    for (source_node_id, entry_id) in keys {
        // An unreadable row is reported per row (like any other failure) so
        // the sweep never discards handles of rows already bound and committed.
        let row = match database
            .read(|connection| load_mapping(connection, &source_node_id, &entry_id))
        {
            Ok(Some(row)) => row,
            Ok(None) => continue,
            Err(error) => {
                outcomes.push(RowOutcome::Failed {
                    source_node_id,
                    entry_id,
                    error,
                });
                continue;
            }
        };
        if row.state != MappingState::Unallocated {
            continue;
        }
        match allocate_candidates(
            database,
            binder,
            pool,
            &source_node_id,
            &entry_id,
            now,
            CandidateMode::Retry,
        ) {
            Ok(AutoAllocation::Bound { mapping, handle }) => {
                outcomes.push(RowOutcome::Bound { mapping, handle });
            }
            Ok(AutoAllocation::Unbound { mapping }) | Ok(AutoAllocation::Unchanged { mapping }) => {
                outcomes.push(RowOutcome::Unbound { mapping });
            }
            Ok(AutoAllocation::Removed { .. }) => continue,
            Err(error) => outcomes.push(RowOutcome::Failed {
                source_node_id,
                entry_id,
                error,
            }),
        }
    }
    Ok(outcomes)
}

/// Distinguishes fresh creation (no row existed before the bind) from retrying
/// an existing `unallocated` row. Creation may insert/upsert, while retry only
/// ever updates the existing row and reports `Removed` when the row vanished
/// during the bind pass instead of resurrecting it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateMode {
    Create,
    Retry,
}

/// One bounded candidate pass: walk the pool in ascending order, skipping
/// ports assigned in the table and ports rejected by the binder.
fn allocate_candidates<B: PortBinder>(
    database: &mut MappingDb<'_>,
    binder: &mut B,
    pool: TcpPool,
    source_node_id: &str,
    entry_id: &str,
    now: i64,
    mode: CandidateMode,
) -> Result<AutoAllocation<B::Handle>, TcpMappingError> {
    let occupied = database.read(assigned_ports)?;
    for port in pool.start..=pool.end {
        if occupied.contains(&port) {
            continue;
        }
        let Ok(handle) = binder.bind_loopback(port) else {
            continue;
        };
        let mapping = TcpMapping {
            source_node_id: source_node_id.to_owned(),
            entry_id: entry_id.to_owned(),
            assigned_port: Some(port),
            mode: MappingMode::Auto,
            state: MappingState::Active,
            last_error: None,
            updated_at: now,
        };
        match mode {
            CandidateMode::Create => match persist_new_active(database, &mapping) {
                Ok(PersistNewActive::Written) => {
                    return Ok(AutoAllocation::Bound { mapping, handle });
                }
                Ok(PersistNewActive::Existing(existing)) => {
                    drop(handle);
                    return Ok(AutoAllocation::Unchanged { mapping: existing });
                }
                Err(PersistNewActiveError::PortTaken) => {
                    drop(handle);
                    continue;
                }
                Err(PersistNewActiveError::Mapping(error)) => {
                    drop(handle);
                    return Err(error);
                }
            },
            CandidateMode::Retry => match persist_retry_active(database, &mapping) {
                Ok(PersistRetry::Updated) => {
                    return Ok(AutoAllocation::Bound { mapping, handle });
                }
                Ok(PersistRetry::Current(existing)) => {
                    drop(handle);
                    return Ok(AutoAllocation::Unchanged { mapping: existing });
                }
                Ok(PersistRetry::Missing) => {
                    drop(handle);
                    return Ok(AutoAllocation::Removed {
                        source_node_id: mapping.source_node_id,
                        entry_id: mapping.entry_id,
                    });
                }
                Err(PersistNewActiveError::PortTaken) => {
                    drop(handle);
                    continue;
                }
                Err(PersistNewActiveError::Mapping(error)) => {
                    drop(handle);
                    return Err(error);
                }
            },
        }
    }
    let mapping = TcpMapping {
        source_node_id: source_node_id.to_owned(),
        entry_id: entry_id.to_owned(),
        assigned_port: None,
        mode: MappingMode::Auto,
        state: MappingState::Unallocated,
        last_error: Some(ERROR_POOL_EXHAUSTED.to_owned()),
        updated_at: now,
    };
    match mode {
        CandidateMode::Create => match persist_unallocated(database, &mapping)? {
            None => Ok(AutoAllocation::Unbound { mapping }),
            Some(existing) => Ok(AutoAllocation::Unchanged { mapping: existing }),
        },
        CandidateMode::Retry => match persist_retry_unallocated(database, &mapping)? {
            PersistRetry::Updated => Ok(AutoAllocation::Unbound { mapping }),
            PersistRetry::Current(existing) => Ok(AutoAllocation::Unchanged { mapping: existing }),
            PersistRetry::Missing => Ok(AutoAllocation::Removed {
                source_node_id: mapping.source_node_id,
                entry_id: mapping.entry_id,
            }),
        },
    }
}

enum PersistNewActive {
    Written,
    Existing(TcpMapping),
}

enum PersistNewActiveError {
    PortTaken,
    Mapping(TcpMappingError),
}

impl From<TcpMappingError> for PersistNewActiveError {
    fn from(error: TcpMappingError) -> Self {
        Self::Mapping(error)
    }
}

fn persist_new_active(
    database: &mut MappingDb<'_>,
    mapping: &TcpMapping,
) -> Result<PersistNewActive, PersistNewActiveError> {
    database.write(|transaction| {
        let existing = load_mapping_tx(&transaction, &mapping.source_node_id, &mapping.entry_id)
            .map_err(PersistNewActiveError::Mapping)?;
        if let Some(existing) = existing {
            // Never renumber or overwrite an existing assigned row.
            if existing.assigned_port.is_some() {
                return Ok(PersistNewActive::Existing(existing));
            }
        }
        match write_mapping_row(&transaction, mapping) {
            Ok(()) => {
                transaction
                    .commit()
                    .map_err(|error| PersistNewActiveError::Mapping(error.into()))?;
                Ok(PersistNewActive::Written)
            }
            Err(error) if is_port_unique_violation(&error) => Err(PersistNewActiveError::PortTaken),
            Err(error) => Err(PersistNewActiveError::Mapping(error.into())),
        }
    })
}

fn persist_unallocated(
    database: &mut MappingDb<'_>,
    mapping: &TcpMapping,
) -> Result<Option<TcpMapping>, TcpMappingError> {
    database.write(|transaction| {
        if let Some(existing) =
            load_mapping_tx(&transaction, &mapping.source_node_id, &mapping.entry_id)?
        {
            // A concurrent committed row with a port wins over the retry.
            if existing.assigned_port.is_some() {
                return Ok(Some(existing));
            }
        }
        write_mapping_row(&transaction, mapping)?;
        transaction.commit()?;
        Ok(None)
    })
}

/// Outcome of an update-only write for an existing `unallocated` row.
enum PersistRetry {
    Updated,
    /// The row still exists but is no longer an unallocated auto row (it has a
    /// port or was turned manual); it is reported as stored and left untouched.
    Current(TcpMapping),
    /// The row no longer exists; nothing was written.
    Missing,
}

/// Retry write for an existing `unallocated` row: conditionally updates it to
/// `active` on the freshly bound port. A deleted row is never re-inserted.
fn persist_retry_active(
    database: &mut MappingDb<'_>,
    mapping: &TcpMapping,
) -> Result<PersistRetry, PersistNewActiveError> {
    database.write(|transaction| {
        let existing = load_mapping_tx(&transaction, &mapping.source_node_id, &mapping.entry_id)
            .map_err(PersistNewActiveError::Mapping)?;
        let Some(existing) = existing else {
            return Ok(PersistRetry::Missing);
        };
        if existing.assigned_port.is_some() || existing.mode == MappingMode::Manual {
            return Ok(PersistRetry::Current(existing));
        }
        let Some(port) = mapping.assigned_port else {
            return Ok(PersistRetry::Current(existing));
        };
        let changed = match transaction.execute(
            "UPDATE tcp_mappings \
         SET assigned_port = ?3, state = 'active', last_error = NULL, updated_at = ?4 \
         WHERE source_node_id = ?1 AND entry_id = ?2 \
           AND assigned_port IS NULL AND mode = 'auto'",
            params![
                mapping.source_node_id,
                mapping.entry_id,
                i64::from(port),
                mapping.updated_at,
            ],
        ) {
            Ok(changed) => changed,
            Err(error) if is_port_unique_violation(&error) => {
                return Err(PersistNewActiveError::PortTaken);
            }
            Err(error) => return Err(PersistNewActiveError::Mapping(error.into())),
        };
        if changed == 0 {
            return Ok(reload_retry_current(&transaction, mapping));
        }
        transaction
            .commit()
            .map_err(|error| PersistNewActiveError::Mapping(error.into()))?;
        Ok(PersistRetry::Updated)
    })
}

/// Retry write for an existing `unallocated` row that exhausted the pool: only
/// refreshes the diagnostic columns and never re-inserts a deleted row.
fn persist_retry_unallocated(
    database: &mut MappingDb<'_>,
    mapping: &TcpMapping,
) -> Result<PersistRetry, TcpMappingError> {
    database.write(|transaction| {
        let existing = load_mapping_tx(&transaction, &mapping.source_node_id, &mapping.entry_id)?;
        let Some(existing) = existing else {
            return Ok(PersistRetry::Missing);
        };
        if existing.assigned_port.is_some() || existing.mode == MappingMode::Manual {
            return Ok(PersistRetry::Current(existing));
        }
        let changed = transaction.execute(
            "UPDATE tcp_mappings \
         SET state = 'unallocated', last_error = ?3, updated_at = ?4 \
         WHERE source_node_id = ?1 AND entry_id = ?2 \
           AND assigned_port IS NULL AND mode = 'auto'",
            params![
                mapping.source_node_id,
                mapping.entry_id,
                mapping.last_error,
                mapping.updated_at,
            ],
        )?;
        if changed == 0 {
            return Ok(reload_retry_current(&transaction, mapping));
        }
        transaction.commit()?;
        Ok(PersistRetry::Updated)
    })
}

/// Conservative fallback when a conditional retry update matched no row inside
/// the immediate transaction: report the current stored row or `Missing`.
fn reload_retry_current(transaction: &Transaction<'_>, mapping: &TcpMapping) -> PersistRetry {
    match load_mapping_tx(transaction, &mapping.source_node_id, &mapping.entry_id) {
        Ok(Some(current)) => PersistRetry::Current(current),
        _ => PersistRetry::Missing,
    }
}

enum PersistRebind {
    Updated,
    /// The row is still present on a different port (renumbered while
    /// binding); it was left untouched and is reported as stored.
    Renumbered(TcpMapping),
    /// The row no longer exists.
    Missing,
}

/// Updates only the state, diagnostic and timestamp of the same historical
/// port; the port and mode are never rewritten by a rebind.
fn persist_rebind_state(
    database: &mut MappingDb<'_>,
    mapping: &TcpMapping,
) -> Result<PersistRebind, TcpMappingError> {
    database.write(|transaction| {
        let existing = load_mapping_tx(&transaction, &mapping.source_node_id, &mapping.entry_id)?;
        let Some(existing) = existing else {
            return Ok(PersistRebind::Missing);
        };
        if existing.assigned_port != mapping.assigned_port {
            return Ok(PersistRebind::Renumbered(existing));
        }
        transaction.execute(
            "UPDATE tcp_mappings SET state = ?3, last_error = ?4, updated_at = ?5 \
         WHERE source_node_id = ?1 AND entry_id = ?2 AND assigned_port = ?6",
            params![
                mapping.source_node_id,
                mapping.entry_id,
                mapping.state.as_str(),
                mapping.last_error,
                mapping.updated_at,
                mapping.assigned_port.map(i64::from),
            ],
        )?;
        transaction.commit()?;
        Ok(PersistRebind::Updated)
    })
}

fn load_keys(connection: &Connection) -> Result<Vec<(String, String)>, TcpMappingError> {
    let mut statement = connection.prepare(
        "SELECT source_node_id, entry_id FROM tcp_mappings \
         ORDER BY source_node_id, entry_id",
    )?;
    let rows = statement.query_map([], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
    })?;
    let mut keys = Vec::new();
    for row in rows {
        keys.push(row?);
    }
    Ok(keys)
}

fn assigned_ports(connection: &Connection) -> Result<BTreeSet<u16>, TcpMappingError> {
    let mut statement = connection
        .prepare("SELECT assigned_port FROM tcp_mappings WHERE assigned_port IS NOT NULL")?;
    let rows = statement.query_map([], |row| row.get::<_, i64>(0))?;
    let mut ports = BTreeSet::new();
    for row in rows {
        let port = row?;
        let port = u16::try_from(port).map_err(|_| TcpMappingError::InvalidRow {
            source_node_id: String::new(),
            entry_id: String::new(),
            reason: format!("assigned_port {port} is out of range"),
        })?;
        ports.insert(port);
    }
    Ok(ports)
}

fn load_mapping_tx(
    transaction: &Transaction<'_>,
    source_node_id: &str,
    entry_id: &str,
) -> Result<Option<TcpMapping>, TcpMappingError> {
    let row = transaction
        .query_row(
            SELECT_MAPPING_SQL,
            params![source_node_id, entry_id],
            decode_row_columns,
        )
        .optional()?;
    row.map(decode_row).transpose()
}

fn write_mapping_row(
    transaction: &Transaction<'_>,
    mapping: &TcpMapping,
) -> Result<(), rusqlite::Error> {
    transaction.execute(
        UPSERT_MAPPING_SQL,
        params![
            mapping.source_node_id,
            mapping.entry_id,
            mapping.assigned_port.map(i64::from),
            mapping.mode.as_str(),
            mapping.state.as_str(),
            mapping.last_error,
            mapping.updated_at,
        ],
    )?;
    Ok(())
}

type RawMappingRow = (
    String,
    String,
    Option<i64>,
    String,
    String,
    Option<String>,
    i64,
);

fn decode_row_columns(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawMappingRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
    ))
}

fn decode_row(row: RawMappingRow) -> Result<TcpMapping, TcpMappingError> {
    let (source_node_id, entry_id, assigned_port, mode, state, last_error, updated_at) = row;
    let mode = MappingMode::parse(&mode).ok_or_else(|| TcpMappingError::InvalidRow {
        source_node_id: source_node_id.clone(),
        entry_id: entry_id.clone(),
        reason: format!("unknown mode {mode:?}"),
    })?;
    let state = MappingState::parse(&state).ok_or_else(|| TcpMappingError::InvalidRow {
        source_node_id: source_node_id.clone(),
        entry_id: entry_id.clone(),
        reason: format!("unknown state {state:?}"),
    })?;
    let assigned_port = match assigned_port {
        None => None,
        Some(value) => Some(
            u16::try_from(value).map_err(|_| TcpMappingError::InvalidRow {
                source_node_id: source_node_id.clone(),
                entry_id: entry_id.clone(),
                reason: format!("assigned_port {value} is out of range"),
            })?,
        ),
    };
    Ok(TcpMapping {
        source_node_id,
        entry_id,
        assigned_port,
        mode,
        state,
        last_error,
        updated_at,
    })
}

fn is_port_unique_violation(error: &rusqlite::Error) -> bool {
    matches!(
        error,
        rusqlite::Error::SqliteFailure(code, _)
            if code.code == rusqlite::ErrorCode::ConstraintViolation
                && code.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_UNIQUE
    )
}

/// Failure classification of one manual mapping management operation.
///
/// The management layer maps these variants onto stable administration error
/// codes; the raw SQLite diagnostic never reaches the wire.
#[derive(Debug)]
pub enum MappingCommandError {
    /// The requested port is assigned to another row in the table, or the
    /// port unique index rejected the commit because of a concurrent race.
    PortConflict,
    /// The requested or a candidate port could not be bound on the loopback
    /// addresses; the old row and listener are untouched.
    PortUnavailable,
    /// Automatic restoration found no free bindable port in the pool. The
    /// old row is preserved as-is and no `unallocated` half-written row is
    /// left behind.
    PoolExhausted,
    /// The target mapping row no longer exists; nothing was changed.
    Missing,
    /// SQLite or row decoding failed; the enclosing transaction rolled back
    /// and the old row and listener are untouched.
    Storage(TcpMappingError),
}

impl fmt::Display for MappingCommandError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::PortConflict => write!(formatter, "tcp mapping port conflict"),
            Self::PortUnavailable => write!(formatter, "tcp mapping port unavailable"),
            Self::PoolExhausted => write!(formatter, "tcp mapping port pool exhausted"),
            Self::Missing => write!(formatter, "tcp mapping row missing"),
            Self::Storage(error) => write!(formatter, "tcp mapping storage failure: {error}"),
        }
    }
}

impl std::error::Error for MappingCommandError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Storage(error) => Some(error),
            _ => None,
        }
    }
}

impl From<TcpMappingError> for MappingCommandError {
    fn from(error: TcpMappingError) -> Self {
        Self::Storage(error)
    }
}

/// Committed result of one manual mapping management operation.
#[derive(Debug)]
pub enum MappingCommandOutcome<H> {
    /// The row was committed on a freshly bound port; `handle` owns that
    /// port. The caller (the mapping coordinator) must hand the handle to
    /// the listener registry, replacing the old listener, or release it.
    Rebound {
        /// Persisted row after the commit.
        mapping: TcpMapping,
        /// Listener handle bound to `mapping.assigned_port`.
        handle: H,
    },
    /// The row was updated in place (allocation mode normalized) while its
    /// existing listener stayed installed on the same port; no new bind was
    /// made and the old listener was not touched.
    KeptListener {
        /// Persisted row after the in-place update.
        mapping: TcpMapping,
    },
    /// Nothing was written: the stored row already satisfies the request
    /// exactly (for example a manual row set to the port it already owns).
    Unchanged {
        /// Existing row as stored.
        mapping: TcpMapping,
    },
}

/// Binds one remote mapping to a fixed loopback port.
///
/// `port` must already be range-validated by the caller (1..=65535; the
/// binder rejects `0`). Order of operations: check table occupancy (the row's
/// own port never counts as a conflict), bind `port` while the old listener
/// stays on its old port, then commit `mode = manual`, `state = active`,
/// `assigned_port = port`, `last_error = NULL` in one `BEGIN IMMEDIATE`
/// transaction. A transaction or commit failure drops the fresh handle and
/// leaves the old row and listener untouched. `listener_bound` reports
/// whether the listener registry currently holds a listener for the row; it
/// selects the idempotent path when the row already listens on exactly the
/// requested port.
pub fn set_manual_port<B: PortBinder>(
    connection: &mut Connection,
    binder: &mut B,
    source_node_id: &str,
    entry_id: &str,
    port: u16,
    now: i64,
    listener_bound: bool,
) -> Result<MappingCommandOutcome<B::Handle>, MappingCommandError> {
    set_manual_port_with(
        &mut MappingDb::Raw(connection),
        binder,
        source_node_id,
        entry_id,
        port,
        now,
        listener_bound,
    )
}

pub(super) fn set_manual_port_with<B: PortBinder>(
    database: &mut MappingDb<'_>,
    binder: &mut B,
    source_node_id: &str,
    entry_id: &str,
    port: u16,
    now: i64,
    listener_bound: bool,
) -> Result<MappingCommandOutcome<B::Handle>, MappingCommandError> {
    let existing = database
        .read(|connection| load_mapping(connection, source_node_id, entry_id))
        .map_err(MappingCommandError::Storage)?
        .ok_or(MappingCommandError::Missing)?;
    // The row's own port is never a conflict; another row's port is.
    let occupied = database
        .read(assigned_ports)
        .map_err(MappingCommandError::Storage)?;
    if occupied.contains(&port) && existing.assigned_port != Some(port) {
        return Err(MappingCommandError::PortConflict);
    }
    // Idempotent success: the row already listens on exactly this port.
    if existing.assigned_port == Some(port)
        && existing.state == MappingState::Active
        && listener_bound
    {
        if existing.mode == MappingMode::Manual {
            return Ok(MappingCommandOutcome::Unchanged { mapping: existing });
        }
        // auto -> manual: update only the mode, never rebind.
        update_mode_in_place(database, source_node_id, entry_id, MappingMode::Manual, now)?;
        let mut mapping = existing;
        mapping.mode = MappingMode::Manual;
        mapping.state = MappingState::Active;
        mapping.last_error = None;
        mapping.updated_at = now;
        return Ok(MappingCommandOutcome::KeptListener { mapping });
    }
    // Bind the requested port before the transaction; the old listener keeps
    // the old port until the new row is committed.
    let handle = binder
        .bind_loopback(port)
        .map_err(|_| MappingCommandError::PortUnavailable)?;
    let mapping = TcpMapping {
        source_node_id: source_node_id.to_owned(),
        entry_id: entry_id.to_owned(),
        assigned_port: Some(port),
        mode: MappingMode::Manual,
        state: MappingState::Active,
        last_error: None,
        updated_at: now,
    };
    match commit_active_row(database, &mapping) {
        Ok(CommitActive::Written) => Ok(MappingCommandOutcome::Rebound { mapping, handle }),
        Ok(CommitActive::PortTaken) => {
            drop(handle);
            Err(MappingCommandError::PortConflict)
        }
        Ok(CommitActive::Missing) => {
            drop(handle);
            Err(MappingCommandError::Missing)
        }
        Err(error) => {
            drop(handle);
            Err(MappingCommandError::Storage(error))
        }
    }
}

/// Restores pool-driven automatic port allocation for one mapping.
///
/// When the current port lies inside the current pool and its listener is
/// installed (`listener_bound`), the port and listener are kept and only the
/// mode, state and diagnostic columns are normalized in place. Otherwise the
/// pool is scanned in ascending order for a port no other row owns (the row's
/// own historical port is retryable); the candidate is bound before the row
/// update and the caller swaps the listener after the commit. When no
/// candidate can be bound the error is [`MappingCommandError::PoolExhausted`]
/// and the old row is preserved as-is; no `unallocated` half-written row is
/// ever written by this path.
pub fn restore_auto<B: PortBinder>(
    connection: &mut Connection,
    binder: &mut B,
    pool: TcpPool,
    source_node_id: &str,
    entry_id: &str,
    now: i64,
    listener_bound: bool,
) -> Result<MappingCommandOutcome<B::Handle>, MappingCommandError> {
    restore_auto_with(
        &mut MappingDb::Raw(connection),
        binder,
        pool,
        source_node_id,
        entry_id,
        now,
        listener_bound,
    )
}

pub(super) fn restore_auto_with<B: PortBinder>(
    database: &mut MappingDb<'_>,
    binder: &mut B,
    pool: TcpPool,
    source_node_id: &str,
    entry_id: &str,
    now: i64,
    listener_bound: bool,
) -> Result<MappingCommandOutcome<B::Handle>, MappingCommandError> {
    let existing = database
        .read(|connection| load_mapping(connection, source_node_id, entry_id))
        .map_err(MappingCommandError::Storage)?
        .ok_or(MappingCommandError::Missing)?;
    let in_pool_and_bound = existing
        .assigned_port
        .is_some_and(|port| port >= pool.start && port <= pool.end)
        && listener_bound;
    if in_pool_and_bound {
        update_mode_in_place(database, source_node_id, entry_id, MappingMode::Auto, now)?;
        let mut mapping = existing;
        mapping.mode = MappingMode::Auto;
        mapping.state = MappingState::Active;
        mapping.last_error = None;
        mapping.updated_at = now;
        return Ok(MappingCommandOutcome::KeptListener { mapping });
    }
    // Scan the pool ascending for ports no other row owns; the row's own
    // historical port is excluded from occupancy and therefore retryable.
    let occupied: BTreeSet<u16> = database
        .read(assigned_ports)
        .map_err(MappingCommandError::Storage)?
        .into_iter()
        .filter(|port| Some(*port) != existing.assigned_port)
        .collect();
    for port in pool.start..=pool.end {
        if occupied.contains(&port) {
            continue;
        }
        let Ok(handle) = binder.bind_loopback(port) else {
            continue;
        };
        let mapping = TcpMapping {
            source_node_id: source_node_id.to_owned(),
            entry_id: entry_id.to_owned(),
            assigned_port: Some(port),
            mode: MappingMode::Auto,
            state: MappingState::Active,
            last_error: None,
            updated_at: now,
        };
        match commit_active_row(database, &mapping) {
            Ok(CommitActive::Written) => {
                return Ok(MappingCommandOutcome::Rebound { mapping, handle });
            }
            Ok(CommitActive::PortTaken) => {
                drop(handle);
                return Err(MappingCommandError::PortConflict);
            }
            Ok(CommitActive::Missing) => {
                drop(handle);
                return Err(MappingCommandError::Missing);
            }
            Err(error) => {
                drop(handle);
                return Err(MappingCommandError::Storage(error));
            }
        }
    }
    Err(MappingCommandError::PoolExhausted)
}

/// Bounded retry pass restricted to the given keys.
///
/// Each listed row that is still `unallocated` gets exactly one candidate
/// pass over the current pool; rows in another state (including `active`,
/// `conflict` and manual rows) and rows that are not listed are never
/// touched. This lets the mapping worker retry only the rows its listener
/// coordinator currently knows without a listener after a successful manual
/// management command, without sweeping the whole table.
pub fn retry_unallocated_keys<B: PortBinder>(
    connection: &mut Connection,
    binder: &mut B,
    pool: TcpPool,
    keys: &[(String, String)],
    now: i64,
) -> Result<Vec<RowOutcome<B::Handle>>, TcpMappingError> {
    retry_unallocated_keys_with(&mut MappingDb::Raw(connection), binder, pool, keys, now)
}

pub(super) fn retry_unallocated_keys_with<B: PortBinder>(
    database: &mut MappingDb<'_>,
    binder: &mut B,
    pool: TcpPool,
    keys: &[(String, String)],
    now: i64,
) -> Result<Vec<RowOutcome<B::Handle>>, TcpMappingError> {
    let mut outcomes = Vec::new();
    for (source_node_id, entry_id) in keys {
        let row =
            match database.read(|connection| load_mapping(connection, source_node_id, entry_id)) {
                Ok(Some(row)) => row,
                Ok(None) => continue,
                Err(error) => {
                    outcomes.push(RowOutcome::Failed {
                        source_node_id: source_node_id.clone(),
                        entry_id: entry_id.clone(),
                        error,
                    });
                    continue;
                }
            };
        if row.state != MappingState::Unallocated {
            continue;
        }
        match allocate_candidates(
            database,
            binder,
            pool,
            source_node_id,
            entry_id,
            now,
            CandidateMode::Retry,
        ) {
            Ok(AutoAllocation::Bound { mapping, handle }) => {
                outcomes.push(RowOutcome::Bound { mapping, handle });
            }
            Ok(AutoAllocation::Unbound { mapping }) | Ok(AutoAllocation::Unchanged { mapping }) => {
                outcomes.push(RowOutcome::Unbound { mapping });
            }
            Ok(AutoAllocation::Removed { .. }) => continue,
            Err(error) => outcomes.push(RowOutcome::Failed {
                source_node_id: source_node_id.clone(),
                entry_id: entry_id.clone(),
                error,
            }),
        }
    }
    Ok(outcomes)
}

/// Outcome of committing one active manual-management row.
enum CommitActive {
    /// The row was committed on the bound port.
    Written,
    /// The port unique index rejected the commit (another row owns the port).
    PortTaken,
    /// The target row no longer exists inside the transaction.
    Missing,
}

/// Commits an already bound active row for an existing mapping inside one
/// `BEGIN IMMEDIATE` transaction. A unique-index violation is reported as
/// [`CommitActive::PortTaken`]; any other failure rolls the transaction back
/// (the transaction is dropped without commit) and propagates the error.
fn commit_active_row(
    database: &mut MappingDb<'_>,
    mapping: &TcpMapping,
) -> Result<CommitActive, TcpMappingError> {
    database.write(|transaction| {
        let existing = load_mapping_tx(&transaction, &mapping.source_node_id, &mapping.entry_id)?;
        if existing.is_none() {
            return Ok(CommitActive::Missing);
        }
        let changed = match transaction.execute(
            "UPDATE tcp_mappings \
         SET assigned_port = ?3, mode = ?4, state = ?5, last_error = NULL, updated_at = ?6 \
         WHERE source_node_id = ?1 AND entry_id = ?2",
            params![
                mapping.source_node_id,
                mapping.entry_id,
                mapping.assigned_port.map(i64::from),
                mapping.mode.as_str(),
                mapping.state.as_str(),
                mapping.updated_at,
            ],
        ) {
            Ok(changed) => changed,
            Err(error) if is_port_unique_violation(&error) => {
                // The transaction rolls back by being dropped without commit.
                return Ok(CommitActive::PortTaken);
            }
            Err(error) => return Err(error.into()),
        };
        if changed == 0 {
            return Ok(CommitActive::Missing);
        }
        transaction.commit()?;
        Ok(CommitActive::Written)
    })
}

/// Normalizes the allocation mode, state and diagnostic columns of an
/// existing row in place; the port is never rewritten by this path.
fn update_mode_in_place(
    database: &mut MappingDb<'_>,
    source_node_id: &str,
    entry_id: &str,
    mode: MappingMode,
    now: i64,
) -> Result<(), MappingCommandError> {
    database.write(|transaction| {
        let changed = transaction
            .execute(
                "UPDATE tcp_mappings \
             SET mode = ?3, state = 'active', last_error = NULL, updated_at = ?4 \
             WHERE source_node_id = ?1 AND entry_id = ?2",
                params![source_node_id, entry_id, mode.as_str(), now],
            )
            .map_err(|error| MappingCommandError::Storage(error.into()))?;
        if changed == 0 {
            return Err(MappingCommandError::Missing);
        }
        transaction
            .commit()
            .map_err(|error| MappingCommandError::Storage(error.into()))?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::scheduler::{Role, Scheduler};
    use rusqlite::TransactionState;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    fn open_mapping(path: &std::path::Path) -> Connection {
        crate::storage::create_database(path, &"a".repeat(64)).unwrap();
        crate::storage::open_tcp_mapping_database(path).unwrap().0
    }

    #[test]
    fn scheduled_begin_busy_yields_to_reads_and_runs_the_body_once() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("mapping.sqlite");
        let mapping = open_mapping(&path);
        let outside = Connection::open(&path).unwrap();
        let scheduler = Arc::new(Scheduler::default());
        let other = Database::new(Connection::open(&path).unwrap(), &scheduler, Role::Sync);
        let holder = other.read().unwrap();
        outside.execute_batch("BEGIN IMMEDIATE").unwrap();

        let mut database = Database::new(mapping, &scheduler, Role::Mapping);
        let worker = std::thread::spawn(move || {
            let mut adapter = MappingDb::scheduled(&mut database);
            adapter.write(|tx| -> Result<u32, TcpMappingError> {
                let timeout = tx.pragma_query_value(None, "busy_timeout", |row| row.get(0))?;
                tx.execute(
                    "INSERT INTO tcp_mappings VALUES (?1, 'test', NULL, 'auto', 'unallocated', NULL, 0)",
                    ["b".repeat(64)],
                )?;
                tx.commit()?;
                Ok(timeout)
            })
        });
        let deadline = Instant::now() + Duration::from_secs(1);
        while scheduler.waiting() != 1 {
            assert!(Instant::now() < deadline, "mapping writer queued");
            std::thread::yield_now();
        }
        drop(holder);

        // The FIFO hands the first turn to the queued mapping writer. This
        // read can only acquire after that writer has yielded on BEGIN BUSY.
        let access = other
            .read()
            .expect("read admits while outside RESERVED is held");
        assert!(load_all_mappings(&access).unwrap().is_empty());
        assert!(!worker.is_finished());
        drop(access);
        outside.execute_batch("ROLLBACK").unwrap();

        assert_eq!(
            worker.join().unwrap().unwrap(),
            5_000,
            "timeout restored for transaction body"
        );
        assert_eq!(load_all_mappings(&other.read().unwrap()).unwrap().len(), 1);
    }

    #[test]
    fn scheduled_commit_busy_does_not_replay_the_transaction_body() {
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("commit.sqlite");
        let connection = open_mapping(&path);
        connection.busy_timeout(Duration::from_millis(15)).unwrap();
        let mut database = Database::isolated(connection, Role::Mapping);
        let reader = Connection::open(&path).unwrap();
        reader
            .execute_batch("BEGIN; SELECT COUNT(*) FROM tcp_mappings")
            .unwrap();
        assert!(matches!(
            reader.transaction_state(rusqlite::DEFAULT_NAME),
            Ok(TransactionState::Read)
        ));

        // Capture the actual transaction body boundary. The outside reader
        // allows BEGIN IMMEDIATE and the write, then stalls COMMIT.
        let mut calls = 0;
        let result = MappingDb::scheduled(&mut database).write(|tx| -> Result<(), TcpMappingError> {
            calls += 1;
            tx.execute(
                "INSERT INTO tcp_mappings VALUES (?1, 'test', NULL, 'auto', 'unallocated', NULL, 0)",
                ["b".repeat(64)],
            )?;
            tx.commit()?;
            Ok(())
        });
        assert_eq!(calls, 1);
        let Err(TcpMappingError::Sqlite(rusqlite::Error::SqliteFailure(code, _))) = result else {
            panic!("expected COMMIT BUSY, got {result:?}");
        };
        assert_eq!(code.extended_code.get(), rusqlite::ffi::SQLITE_BUSY);
        reader.execute_batch("ROLLBACK").unwrap();
        let access = database.read().unwrap();
        assert!(access.is_autocommit());
        assert!(load_all_mappings(&access).unwrap().is_empty());
    }

    #[test]
    fn scheduled_candidate_bind_can_run_another_role_and_stale_fence_releases_it() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        struct Handle(Arc<AtomicUsize>);
        impl Drop for Handle {
            fn drop(&mut self) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }

        struct Publisher {
            database: Database,
            releases: Arc<AtomicUsize>,
        }

        impl PortBinder for Publisher {
            type Handle = Handle;

            fn bind_loopback(&mut self, _port: u16) -> Result<Self::Handle, PortBindFailure> {
                let access = self
                    .database
                    .write()
                    .expect("bind must run outside the SQL turn");
                assert_eq!(
                    access
                        .execute(
                            "UPDATE remote_directory_projections SET snapshot = X'0203'",
                            []
                        )
                        .unwrap(),
                    1
                );
                Ok(Handle(Arc::clone(&self.releases)))
            }
        }

        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("fence.sqlite");
        let mut mapping = open_mapping(&path);
        let source = "b".repeat(64);
        let grant = "c".repeat(64);
        mapping.execute(
            "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) VALUES (?1, 'outbound', 'active', 1, ?2, 'test')",
            params![source, grant],
        ).unwrap();
        mapping.execute(
            "INSERT INTO remote_directory_projections (source_node_id, node_name, version, grant_id, snapshot) VALUES (?1, 'peer', 1, ?2, X'01')",
            params![source, grant],
        ).unwrap();
        let old = TcpMapping {
            source_node_id: source.clone(),
            entry_id: "old".to_owned(),
            assigned_port: Some(44_999),
            mode: MappingMode::Manual,
            state: MappingState::Active,
            last_error: None,
            updated_at: 0,
        };
        upsert_mapping(&mut mapping, &old).unwrap();
        mapping
            .execute_batch("INSERT INTO temp.tcp_fence_enabled VALUES (1)")
            .unwrap();
        mapping
            .execute(
                "INSERT INTO temp.tcp_expected_sources VALUES (?1, X'01', ?2)",
                params![source, grant],
            )
            .unwrap();
        mapping
            .execute(
                "INSERT INTO temp.tcp_expected_keys VALUES (?1, 'new')",
                [&source],
            )
            .unwrap();

        let scheduler = Arc::new(Scheduler::default());
        let mut mapping = Database::new(mapping, &scheduler, Role::Mapping);
        let mut publisher = Publisher {
            database: Database::new(Connection::open(&path).unwrap(), &scheduler, Role::Sync),
            releases: Arc::default(),
        };
        let pool = TcpPool {
            start: 45_000,
            end: 45_000,
        };
        let result = allocate_auto_with(
            &mut MappingDb::scheduled(&mut mapping),
            &mut publisher,
            pool,
            &source,
            "new",
            0,
        );
        assert!(matches!(
            result,
            Err(TcpMappingError::Sqlite(rusqlite::Error::SqliteFailure(code, _)))
                if code.extended_code.get() == rusqlite::ffi::SQLITE_CONSTRAINT_TRIGGER
        ));
        assert_eq!(publisher.releases.load(Ordering::Relaxed), 1);
        assert_eq!(
            load_all_mappings(&mapping.read().unwrap()).unwrap(),
            vec![old]
        );
    }
}
