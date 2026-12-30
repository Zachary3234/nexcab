//! Directory-driven listener lifecycle: startup restore, snapshot sync,
//! offline reconnect, entry removal and grant revocation.
//!
//! [`DirectoryListeners`] sits between the mapping layer and the
//! [`ListenerRegistry`]: it receives committed directory snapshots and grant
//! revocations as events, asks an [`AllocationSource`] for port allocations,
//! transfers returned [`BoundLoopback`] handles into the registry once, and
//! releases listeners when entries or grants disappear.
//!
//! The caller supplies only entries that come from the committed directory
//! projection and hold an active outbound grant; this layer never widens the
//! desired set on its own.
//!
//! # Allocation seam
//!
//! [`AllocationSource`] is the listener-side view of the mapping layer. The
//! production adapter wraps the mapping module's free functions and a
//! [`PortBinder`]-shaped binder (see [`super::LoopbackBinder`]): `allocate`
//! maps to `allocate_auto`, `rebind` to `rebind_mapping`, `restore_all` and
//! `retry_unallocated` to the batch functions, and `remove_mapping` to the
//! record deletion. Test doubles drive the event scenarios without SQLite.
//!
//! # Ownership and idempotency rules
//!
//! - Every returned handle is consumed exactly once: either installed in the
//!   registry or explicitly released (`handle.release()`), which closes its
//!   sockets synchronously. Handles for keys that are no longer desired are
//!   released and never installed.
//! - Repeated snapshots and reconnect re-syncs do not re-allocate or rebind
//!   active listeners: known keys with an installed port cause zero allocator
//!   calls and zero bind attempts.
//! - A snapshot or reconnect sync gives each known key without a listener
//!   (unallocated or conflict) at most one bounded `rebind` attempt; new keys
//!   get exactly one `allocate` attempt. Per-key allocation failures are
//!   recorded in the outcome and leave the key untracked so the next snapshot
//!   retries it; they never abort sibling allocations.
//! - Any release (entry removal or grant revocation) triggers one bounded
//!   `retry_unallocated` pass over the mapping layer's `unallocated` rows.
//! - Removal and revocation close the listener, await its accept tasks and
//!   release the port before returning; the mapping record is deleted through
//!   `remove_mapping` (manual mode is not preserved).
//! - Each event has a synchronous registration phase followed by an
//!   asynchronous cleanup phase. Before the first await, **every** key leaving
//!   the desired set or being revoked moves from `known` into
//!   `pending_cleanup`, and listener stops are initiated for the whole batch
//!   plus every earlier pending key (`ListenerRegistry::begin_remove`).
//!   Cancelling the future at any later await point therefore keeps the
//!   cleanup responsibility for the whole batch and leaves no old listener
//!   running; this holds even when an earlier pending-cleanup retry is the
//!   await that suspends. The async phase awaits each stop and then deletes
//!   the mapping record; a failed `remove_mapping` keeps the key pending for
//!   the next event. While a key is pending cleanup its stale record is never
//!   rebound: a desired re-appearance of the key waits for the successful
//!   stop-and-delete cleanup and only then allocates fresh, and any mid-flight
//!   handle returned for it is released.
//! - A release event is a real listener stop (`RemoveOutcome::Removed{port}`)
//!   or the deletion of an existing mapping row that carried a port
//!   reservation (`AllocationSource::reserved_port` returned `Some` and
//!   `remove_mapping` returned `Ok(true)`). Deleting a port-less row
//!   (`unallocated`, no listener, `reserved_port == None`) is **not** a
//!   release and the plain existence of a removal/revocation batch is not
//!   enough. Old pending cleanup that actually released a port and this
//!   event's own batch release are merged into a single bounded
//!   `retry_unallocated` pass, so each blocked mapping is attempted at most
//!   once per event; events with no release do not trigger a retry pass.
//!   The pending set is in-memory only; a process restart relies on the caller
//!   trimming invalid rows before restoring.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use super::{BoundLoopback, ConnectionGate, ListenerRegistry, MappingKey, RemoveOutcome};

/// Error reported by the allocation seam (mapping layer failure).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AllocationError {
    /// Bounded human-readable diagnostic; never contains an upstream address.
    pub message: String,
}

impl AllocationError {
    /// Creates an allocation error from a diagnostic message.
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for AllocationError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for AllocationError {}

/// Outcome of one single-key allocation or rebind attempt.
#[derive(Debug)]
pub enum AllocationOutcome {
    /// The mapping is active and bound to this handle.
    Bound {
        /// Bound loopback sockets for the assigned port; the caller takes
        /// ownership unchanged and must hand it to the registry or release it.
        handle: BoundLoopback,
    },
    /// The mapping was persisted without a handle (`unallocated` or
    /// `conflict`).
    Unbound,
    /// A single row failed without rolling back successful sibling rows.
    Failed {
        /// Failure diagnostic for this key.
        error: AllocationError,
    },
    /// An existing mapping record (active, conflict or manual) was left
    /// untouched with zero bind attempts; returned by `allocate` only.
    Unchanged,
}

/// Allocation and persistence seam owned by the mapping layer.
///
/// Semantics mirror the mapping layer's published functions:
///
/// | method | mapping function | listener expectation |
/// |---|---|---|
/// | `allocate` | automatic allocation on first discovery | existing records return `Unchanged` with zero bind attempts; new records attempt pool candidates in ascending order once each |
/// | `rebind` | rebind / blocked-record retry | reuses the historical port when one exists (never renumbers silently), or runs one bounded candidate pass for `unallocated` rows |
/// | `restore_all` | startup restore | returns one outcome per persisted row, including rows without a listener |
/// | `retry_unallocated` | bounded retry after a release | returns outcomes for `unallocated` rows only; never touches bound rows |
/// | `retry_keys` | bounded retry restricted to given keys | only the listed `unallocated` rows get one candidate attempt each |
/// | `remove_mapping` | record deletion | deletes the mapping row for the key (including manual mode) |
/// | `reserved_port` | persisted `assigned_port` of the row | **required** query; tells releasing a port reservation (`active`/`conflict`/`manual`) apart from deleting a port-less `unallocated` row |
///
/// A `Bound` outcome must contain the very handle returned by the one bind
/// attempt for that port; the coordinator never binds a port itself.
pub trait AllocationSource {
    /// First discovery of a desired key; existing records are unchanged.
    fn allocate(&mut self, key: &MappingKey) -> Result<AllocationOutcome, AllocationError>;

    /// Rebind or retry an existing record that currently has no listener.
    fn rebind(&mut self, key: &MappingKey) -> Result<AllocationOutcome, AllocationError>;

    /// Startup pass over every persisted mapping row.
    fn restore_all(&mut self) -> Result<Vec<(MappingKey, AllocationOutcome)>, AllocationError>;

    /// Bounded pass over `unallocated` rows after a port release.
    fn retry_unallocated(
        &mut self,
    ) -> Result<Vec<(MappingKey, AllocationOutcome)>, AllocationError>;

    /// Bounded pass restricted to the given keys only.
    ///
    /// Each listed row that is still `unallocated` gets exactly one
    /// candidate attempt; rows in another state and rows that are not
    /// listed are never touched. Used after a successful manual management
    /// command so blocked sibling mappings get one retry each without
    /// sweeping the whole table.
    fn retry_keys(
        &mut self,
        keys: &[MappingKey],
    ) -> Result<Vec<(MappingKey, AllocationOutcome)>, AllocationError>;

    /// Deletes the mapping record for `key`; returns whether a row existed.
    fn remove_mapping(&mut self, key: &MappingKey) -> Result<bool, AllocationError>;

    /// Returns the port currently reserved by the mapping row for `key`
    /// (`assigned_port` of an `active`, `conflict` or `manual` row), or
    /// `None` when the row is `unallocated` or missing. Storage failures
    /// retain pending cleanup and must never be treated as a missing row.
    ///
    /// The coordinator queries this before deleting a row to distinguish
    /// releasing a real port reservation from deleting a port-less row.
    ///
    /// This method is **required** and has no default implementation: an
    /// adapter that forgets to report reservations must fail to compile
    /// rather than silently suppressing release-triggered retries.
    fn reserved_port(&self, key: &MappingKey) -> Result<Option<u16>, AllocationError>;
}

/// One desired mapping as known to the listener coordinator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnownMapping {
    /// Mapping key including the outbound grant for production listeners.
    pub key: MappingKey,
    /// Port of the installed listener, or `None` when the mapping is desired
    /// but has no listener (`unallocated` or `conflict`).
    pub port: Option<u16>,
}

/// Outcome of [`DirectoryListeners::restore`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RestoreOutcome {
    /// Listeners installed from bound handles, with their port.
    pub installed: Vec<(MappingKey, u16)>,
    /// Persisted rows left without a listener (`unallocated`/`conflict`).
    pub unbound: Vec<MappingKey>,
    /// Rows whose handle could not be installed (the handle was closed).
    pub failed: Vec<(MappingKey, AllocationError)>,
    /// Duplicate or stray handles released without installing a listener.
    pub discarded: Vec<MappingKey>,
}

/// Outcome of [`DirectoryListeners::apply_snapshot`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SnapshotOutcome {
    /// Keys closed and released because they left the desired set.
    pub removed: Vec<MappingKey>,
    /// New keys allocated and installed with their port.
    pub allocated: Vec<(MappingKey, u16)>,
    /// Known listener-less keys rebound and installed by this snapshot sync.
    pub rebound: Vec<(MappingKey, u16)>,
    /// Previously `unallocated` keys installed by the release-triggered retry.
    pub retried: Vec<(MappingKey, u16)>,
    /// New keys that ended without a listener (`unallocated`).
    pub unbound: Vec<MappingKey>,
    /// Per-key allocation or install failures; the key stays retryable.
    pub failed: Vec<(MappingKey, AllocationError)>,
    /// Stray handles released without installing a listener.
    pub discarded: Vec<MappingKey>,
    /// Pending cleanup responsibilities completed in this event (listener
    /// stop awaited and mapping record deleted).
    pub cleaned: Vec<MappingKey>,
    /// Keys whose listener stop and/or mapping-record deletion is still
    /// pending; they are never allocated, rebound or installed until cleanup
    /// completes.
    pub pending_cleanup: Vec<MappingKey>,
    /// Batch-level allocation errors (for example a failed retry pass read).
    pub errors: Vec<AllocationError>,
}

/// Outcome of one management-command retry pass over the keys currently
/// known without a listener ([`DirectoryListeners::retry_listener_less`]).
#[derive(Debug, Default)]
pub struct KeyRetryOutcome {
    /// Keys whose blocked mapping got a listener installed, with the new
    /// port.
    pub installed: Vec<(MappingKey, u16)>,
    /// Keys whose retry row failed or whose listener could not be
    /// installed; they stay retryable.
    pub failed: Vec<MappingKey>,
    /// Batch-level retry failure; the whole pass read nothing.
    pub batch_error: Option<AllocationError>,
}

/// Outcome of [`DirectoryListeners::revoke_source`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RevokeOutcome {
    /// Keys whose listeners were closed and released by the revocation.
    pub released: Vec<MappingKey>,
    /// Previously `unallocated` keys installed by the release-triggered retry.
    pub retried: Vec<(MappingKey, u16)>,
    /// Per-key allocation or record removal failures.
    pub failed: Vec<(MappingKey, AllocationError)>,
    /// Stray handles released without installing a listener.
    pub discarded: Vec<MappingKey>,
    /// Pending cleanup responsibilities completed in this event (listener
    /// stop awaited and mapping record deleted).
    pub cleaned: Vec<MappingKey>,
    /// Keys whose listener stop and/or mapping-record deletion is still
    /// pending; they are never allocated, rebound or installed until cleanup
    /// completes.
    pub pending_cleanup: Vec<MappingKey>,
    /// Batch-level allocation errors.
    pub errors: Vec<AllocationError>,
}

#[derive(Debug, Default)]
struct RetryTally {
    retried: Vec<(MappingKey, u16)>,
    failed: Vec<(MappingKey, AllocationError)>,
    discarded: Vec<MappingKey>,
}

/// Listener coordinator driven by directory snapshots and grant revocations.
pub struct DirectoryListeners {
    registry: Arc<ListenerRegistry>,
    known: BTreeMap<MappingKey, Option<u16>>,
    pending_cleanup: BTreeSet<MappingKey>,
}

impl DirectoryListeners {
    pub(crate) fn registry_handle(&self) -> Arc<ListenerRegistry> {
        Arc::clone(&self.registry)
    }

    /// Creates an empty coordinator with the given admission gate.
    pub fn new(gate: Arc<dyn ConnectionGate>) -> Self {
        Self {
            registry: Arc::new(ListenerRegistry::new(gate)),
            known: BTreeMap::new(),
            pending_cleanup: BTreeSet::new(),
        }
    }

    /// Wraps an existing listener registry.
    pub fn with_registry(registry: ListenerRegistry) -> Self {
        Self {
            registry: Arc::new(registry),
            known: BTreeMap::new(),
            pending_cleanup: BTreeSet::new(),
        }
    }

    /// Access to the underlying registry (counters, sink attachment,
    /// active listener snapshots).
    pub fn registry(&self) -> &ListenerRegistry {
        &self.registry
    }

    /// Returns the desired mappings known to the coordinator, sorted by key.
    pub fn known_mappings(&self) -> Vec<KnownMapping> {
        self.known
            .iter()
            .map(|(key, port)| KnownMapping {
                key: key.clone(),
                port: *port,
            })
            .collect()
    }

    /// Returns `Some(port)` for an installed listener, `Some(None)` for a
    /// desired mapping without a listener, or `None` for an untracked key.
    pub fn known_port(&self, key: &MappingKey) -> Option<Option<u16>> {
        self.known.get(key).copied()
    }

    /// Returns keys with a pending cleanup responsibility (listener stop
    /// and/or mapping-record deletion outstanding), sorted by key.
    pub fn pending_cleanup(&self) -> Vec<MappingKey> {
        self.pending_cleanup.iter().cloned().collect()
    }

    pub(crate) fn queue_cleanup(&mut self, keys: impl IntoIterator<Item = MappingKey>) {
        for key in keys {
            self.known.remove(&key);
            self.registry.begin_remove(&key);
            self.pending_cleanup.insert(key);
        }
    }

    pub(crate) fn cleanup_pending_for(&self, key: &MappingKey) -> bool {
        self.pending_cleanup.contains(key)
    }

    /// Restores persisted mappings at daemon startup.
    ///
    /// Installs every handle returned by [`AllocationSource::restore_all`] and
    /// records remaining rows as desired without a listener. The outer error
    /// is returned only when the mapping layer fails before any bind; rows
    /// without a handle are reported in `unbound` and rows with a failed
    /// install in `failed`.
    pub async fn restore(
        &mut self,
        alloc: &mut dyn AllocationSource,
    ) -> Result<RestoreOutcome, AllocationError> {
        let rows = alloc.restore_all()?;
        let mut outcome = RestoreOutcome::default();
        for (key, allocation) in rows {
            if self.known.contains_key(&key) {
                if let AllocationOutcome::Bound { handle } = allocation {
                    handle.release();
                    outcome.discarded.push(key);
                }
                continue;
            }
            match allocation {
                AllocationOutcome::Bound { handle } => {
                    let port = handle.port();
                    match self.registry.install(key.clone(), handle).await {
                        Ok(_) => {
                            self.known.insert(key.clone(), Some(port));
                            outcome.installed.push((key, port));
                        }
                        Err(error) => {
                            self.known.insert(key.clone(), None);
                            outcome
                                .failed
                                .push((key, AllocationError::new(error.to_string())));
                        }
                    }
                }
                AllocationOutcome::Failed { error } => outcome.failed.push((key, error)),
                AllocationOutcome::Unbound | AllocationOutcome::Unchanged => {
                    self.known.insert(key.clone(), None);
                    outcome.unbound.push(key);
                }
            }
        }
        Ok(outcome)
    }

    /// Applies one committed directory snapshot (or reconnect re-sync) for the
    /// complete set of desired remote mappings.
    ///
    /// Order of operations:
    /// 1. Close and release keys that left the desired set, deleting their
    ///    mapping records (the whole removal batch is registered and its
    ///    listener stops initiated synchronously before the first await).
    /// 2. If any key was released, run one bounded `retry_unallocated` pass.
    /// 3. Give each new key one `allocate` attempt.
    /// 4. Give each known desired key still without a listener (and not
    ///    already attempted in this event) one bounded `rebind` attempt.
    ///
    /// Active listeners of unchanged keys are never touched: zero allocator
    /// calls and zero bind attempts for them.
    pub async fn apply_snapshot(
        &mut self,
        desired: &[MappingKey],
        alloc: &mut dyn AllocationSource,
    ) -> SnapshotOutcome {
        self.apply(desired, alloc, true).await
    }

    pub(crate) async fn reconcile(
        &mut self,
        desired: &[MappingKey],
        alloc: &mut dyn AllocationSource,
    ) -> SnapshotOutcome {
        // Every desired key already gets its own attempt. A bulk retry could
        // bind a row whose removal was queued or whose listener is unknown.
        self.apply(desired, alloc, false).await
    }

    async fn apply(
        &mut self,
        desired: &[MappingKey],
        alloc: &mut dyn AllocationSource,
        retry_released: bool,
    ) -> SnapshotOutcome {
        let mut outcome = SnapshotOutcome::default();
        let mut attempted = BTreeSet::new();
        let mut desired_set: BTreeSet<MappingKey> = BTreeSet::new();
        let mut ordered: Vec<MappingKey> = Vec::new();
        for key in desired {
            if desired_set.insert(key.clone()) {
                ordered.push(key.clone());
            }
        }

        // Synchronous registration phase: before the first await, move every
        // key leaving the desired set out of `known` and into
        // `pending_cleanup`, then initiate listener stops for the whole batch
        // plus every earlier pending key. A cancellation at any later await
        // keeps the responsibility for the whole batch and leaves no old
        // listener running.
        let pending_before: Vec<MappingKey> = self.pending_cleanup.iter().cloned().collect();
        let removed_keys: Vec<MappingKey> = self
            .known
            .keys()
            .filter(|key| !desired_set.contains(*key))
            .cloned()
            .collect();
        for key in &removed_keys {
            self.known.remove(key);
            self.pending_cleanup.insert(key.clone());
        }
        for key in &self.pending_cleanup {
            self.registry.begin_remove(key);
        }

        // Asynchronous cleanup phase.
        // 0. Finish cleanup responsibilities recorded by an earlier event or
        //    a cancelled earlier call. A key whose cleanup succeeds here
        //    becomes eligible for a fresh allocation in step 3 when desired.
        let old_cleanup_released = self
            .retry_pending_cleanup(
                &pending_before,
                alloc,
                &mut outcome.cleaned,
                &mut outcome.failed,
            )
            .await;

        // 1. Finish this event's removal batch.
        let batch_released = self
            .remove_batch_keys(
                &removed_keys,
                alloc,
                &mut outcome.removed,
                &mut outcome.failed,
            )
            .await;

        // 2. Release-triggered bounded retry of unallocated records. Only an
        //    actual listener stop or port-reservation release counts; old
        //    cleanup release and this event's batch release are merged into
        //    one bounded pass, so each blocked mapping is attempted at most
        //    once per event.
        let released_this_event = old_cleanup_released || batch_released;
        if released_this_event && retry_released {
            let (tally, errors) = self
                .collect_retry(&desired_set, alloc, &mut attempted)
                .await;
            outcome.retried = tally.retried;
            outcome.failed.extend(tally.failed);
            outcome.discarded = tally.discarded;
            outcome.errors = errors;
        }

        // 3. New keys: exactly one allocate attempt each. Keys still pending
        //    record cleanup are skipped so their stale row is never rebound.
        for key in &ordered {
            if self.known.contains_key(key)
                || self.pending_cleanup.contains(key)
                || attempted.contains(key)
            {
                continue;
            }
            match alloc.allocate(key) {
                Ok(AllocationOutcome::Bound { handle }) => {
                    attempted.insert(key.clone());
                    let port = handle.port();
                    match self.registry.install(key.clone(), handle).await {
                        Ok(_) => {
                            self.known.insert(key.clone(), Some(port));
                            outcome.allocated.push((key.clone(), port));
                        }
                        Err(error) => {
                            self.known.insert(key.clone(), None);
                            outcome
                                .failed
                                .push((key.clone(), AllocationError::new(error.to_string())));
                        }
                    }
                }
                Ok(AllocationOutcome::Unbound) => {
                    attempted.insert(key.clone());
                    self.known.insert(key.clone(), None);
                    outcome.unbound.push(key.clone());
                }
                Ok(AllocationOutcome::Unchanged) => {
                    // Existing record left untouched with zero bind attempts;
                    // the next step materializes its listener with one rebind.
                    self.known.insert(key.clone(), None);
                }
                Ok(AllocationOutcome::Failed { error }) | Err(error) => {
                    // Untracked so the next snapshot retries this key only.
                    outcome.failed.push((key.clone(), error));
                }
            }
        }

        // 4. Snapshot-sync trigger: one bounded rebind per known listener-less
        //    desired key not already attempted in this event.
        let rebind_keys: Vec<MappingKey> = ordered
            .iter()
            .filter(|key| !attempted.contains(*key) && matches!(self.known.get(*key), Some(None)))
            .cloned()
            .collect();
        for key in rebind_keys {
            match alloc.rebind(&key) {
                Ok(AllocationOutcome::Bound { handle }) => {
                    let port = handle.port();
                    match self.registry.install(key.clone(), handle).await {
                        Ok(_) => {
                            self.known.insert(key.clone(), Some(port));
                            outcome.rebound.push((key, port));
                        }
                        Err(error) => {
                            outcome
                                .failed
                                .push((key, AllocationError::new(error.to_string())));
                        }
                    }
                }
                Ok(AllocationOutcome::Unbound | AllocationOutcome::Unchanged) => {}
                Ok(AllocationOutcome::Failed { error }) | Err(error) => {
                    outcome.failed.push((key, error))
                }
            }
        }
        outcome.pending_cleanup = self.pending_cleanup.iter().cloned().collect();
        outcome
    }

    /// Applies an outbound grant revocation for `source_node_id`: closes and
    /// releases every listener keyed by that source node, deletes the mapping
    /// records (manual mode included) and gives remaining `unallocated` rows
    /// one bounded retry pass because ports were released.
    ///
    /// Other source nodes are untouched. Re-authorization is a fresh
    /// allocation through [`DirectoryListeners::apply_snapshot`].
    pub async fn revoke_source(
        &mut self,
        source_node_id: &str,
        alloc: &mut dyn AllocationSource,
    ) -> RevokeOutcome {
        self.revoke_matching(|key| key.source_node_id == source_node_id, alloc)
            .await
    }

    async fn revoke_matching(
        &mut self,
        matches: impl Fn(&MappingKey) -> bool,
        alloc: &mut dyn AllocationSource,
    ) -> RevokeOutcome {
        let mut outcome = RevokeOutcome::default();
        // Synchronous registration phase: before the first await, move every
        // revoked key out of `known` and into `pending_cleanup`, then initiate
        // listener stops for the whole batch plus every earlier pending key.
        // Cancelling at any later await (including an earlier pending-cleanup
        // retry) keeps the responsibility for the whole batch.
        let pending_before: Vec<MappingKey> = self.pending_cleanup.iter().cloned().collect();
        let keys: Vec<MappingKey> = self
            .known
            .keys()
            .filter(|key| matches(key))
            .cloned()
            .collect();
        for key in &keys {
            self.known.remove(key);
            self.pending_cleanup.insert(key.clone());
        }
        for key in &self.pending_cleanup {
            self.registry.begin_remove(key);
        }

        // Asynchronous cleanup phase.
        // 0. Finish earlier pending cleanup responsibilities first so
        //    repeated events drive them forward.
        let old_cleanup_released = self
            .retry_pending_cleanup(
                &pending_before,
                alloc,
                &mut outcome.cleaned,
                &mut outcome.failed,
            )
            .await;
        // 1. Finish this event's revocation batch (if any).
        let batch_released = if keys.is_empty() {
            false
        } else {
            self.remove_batch_keys(&keys, alloc, &mut outcome.released, &mut outcome.failed)
                .await
        };
        let released_this_event = old_cleanup_released || batch_released;
        if !released_this_event {
            outcome.pending_cleanup = self.pending_cleanup.iter().cloned().collect();
            return outcome;
        }
        // 2. Release-triggered bounded retry: old cleanup that actually
        //    released a port and this event's revocation batch are merged into
        //    one bounded pass, attempting each blocked mapping at most once.
        let desired: BTreeSet<MappingKey> = self.known.keys().cloned().collect();
        let mut attempted = BTreeSet::new();
        let (tally, errors) = self.collect_retry(&desired, alloc, &mut attempted).await;
        outcome.retried = tally.retried;
        outcome.discarded = tally.discarded;
        outcome.failed.extend(tally.failed);
        outcome.errors = errors;
        outcome.pending_cleanup = self.pending_cleanup.iter().cloned().collect();
        outcome
    }

    /// Asynchronous cleanup for keys that were already pending before this
    /// event: awaits the listener stop initiated before the first await, then
    /// deletes the mapping record. Each key stays in `pending_cleanup` until
    /// both steps succeed, so cancellation during the stop wait retains the
    /// responsibility. Successful cleanups move to `cleaned`.
    ///
    /// Returns whether any pending key actually released a port during this
    /// pass: an awaited listener stop (`Removed`) or deletion of an existing
    /// row that carried a port reservation (`reserved_port == Some`). Deleting
    /// a port-less `unallocated` row does not count. Callers merge this with
    /// their own batch release into one bounded retry pass for unallocated
    /// mappings.
    async fn retry_pending_cleanup(
        &mut self,
        keys: &[MappingKey],
        alloc: &mut dyn AllocationSource,
        cleaned: &mut Vec<MappingKey>,
        failed: &mut Vec<(MappingKey, AllocationError)>,
    ) -> bool {
        let mut released = false;
        for key in keys {
            // Re-entry waits for the listener stop to finish before the old
            // row may be deleted and before the key can be allocated again.
            if matches!(
                self.registry.remove(key).await,
                RemoveOutcome::Removed { .. }
            ) {
                released = true;
            }
            let had_reservation = match alloc.reserved_port(key) {
                Ok(port) => port.is_some(),
                Err(error) => {
                    failed.push((key.clone(), error));
                    continue;
                }
            };
            match alloc.remove_mapping(key) {
                Ok(existed) => {
                    if existed && had_reservation {
                        released = true;
                    }
                    self.pending_cleanup.remove(key);
                    cleaned.push(key.clone());
                }
                Err(error) => failed.push((key.clone(), error)),
            }
        }
        released
    }

    /// Asynchronous cleanup for this event's removal or revocation batch:
    /// awaits each listener stop initiated during the synchronous registration
    /// phase, reports the key as removed/released, then deletes the mapping
    /// record. Keys whose deletion fails stay in `pending_cleanup`.
    ///
    /// Returns whether the batch actually released a port: a listener stop
    /// (`Removed`) or the deletion of an existing row with a port reservation
    /// (`reserved_port == Some`). Removing `unallocated` rows without a
    /// listener or reservation releases nothing and returns `false`.
    async fn remove_batch_keys(
        &mut self,
        keys: &[MappingKey],
        alloc: &mut dyn AllocationSource,
        reported: &mut Vec<MappingKey>,
        failed: &mut Vec<(MappingKey, AllocationError)>,
    ) -> bool {
        let mut released = false;
        for key in keys {
            let had_reservation = match alloc.reserved_port(key) {
                Ok(port) => port.is_some(),
                Err(error) => {
                    failed.push((key.clone(), error));
                    continue;
                }
            };
            if matches!(
                self.registry.remove(key).await,
                RemoveOutcome::Removed { .. }
            ) {
                released = true;
            }
            reported.push(key.clone());
            match alloc.remove_mapping(key) {
                Ok(existed) => {
                    if existed && had_reservation {
                        released = true;
                    }
                    self.pending_cleanup.remove(key);
                }
                Err(error) => failed.push((key.clone(), error)),
            }
        }
        released
    }

    /// Replaces the listener for `key` with a freshly bound handle: the new
    /// listener starts first, then the previous listener is stopped and its
    /// release awaited (the registry's install replacement order), so the
    /// old port is free when this returns. The known port is updated on
    /// success; on failure the consumed handle is closed by the registry and
    /// the known state is left untouched.
    ///
    /// Already accepted connections of the replaced key are not aborted or
    /// re-bound by this call: only the accept loops of the old listener are
    /// stopped.
    pub async fn replace_listener(
        &mut self,
        key: MappingKey,
        handle: BoundLoopback,
    ) -> Result<(), AllocationError> {
        let port = handle.port();
        match self.registry.install(key.clone(), handle).await {
            Ok(_) => {
                self.known.insert(key, Some(port));
                Ok(())
            }
            Err(error) => Err(AllocationError::new(error.to_string())),
        }
    }

    /// Runs one bounded retry pass for the keys currently known without a
    /// listener: each listed key gets exactly one candidate attempt through
    /// [`AllocationSource::retry_keys`]; bound handles are installed for
    /// keys still known without a listener, stray handles are released and
    /// the known port is updated. Keys that already have a listener and
    /// rows outside `known` are never touched. This is the post-command
    /// retry driven by a successful manual management command; it never
    /// runs a second pass and never triggers a directory refresh.
    pub async fn retry_listener_less(
        &mut self,
        alloc: &mut dyn AllocationSource,
    ) -> KeyRetryOutcome {
        let mut outcome = KeyRetryOutcome::default();
        let keys: Vec<MappingKey> = self
            .known
            .iter()
            .filter(|(_, port)| port.is_none())
            .map(|(key, _)| key.clone())
            .collect();
        if keys.is_empty() {
            return outcome;
        }
        let rows = match alloc.retry_keys(&keys) {
            Ok(rows) => rows,
            Err(error) => {
                // The triggering management command already succeeded; a
                // batch failure only leaves the rows unbound for a later
                // trigger.
                outcome.batch_error = Some(error);
                return outcome;
            }
        };
        for (key, allocation) in rows {
            match allocation {
                AllocationOutcome::Bound { handle } => {
                    if !matches!(self.known.get(&key), Some(None)) {
                        // Never install a listener for a key that is not
                        // listener-less: release the stray handle at once.
                        handle.release();
                        continue;
                    }
                    let port = handle.port();
                    match self.registry.install(key.clone(), handle).await {
                        Ok(_) => {
                            self.known.insert(key.clone(), Some(port));
                            outcome.installed.push((key, port));
                        }
                        Err(_) => outcome.failed.push(key),
                    }
                }
                AllocationOutcome::Failed { .. } => outcome.failed.push(key),
                AllocationOutcome::Unbound | AllocationOutcome::Unchanged => {}
            }
        }
        outcome
    }

    /// Stops every listener and awaits all accept tasks (daemon stop). The
    /// mapping records are left untouched.
    pub async fn shutdown(&mut self) -> usize {
        self.registry.shutdown().await
    }

    async fn collect_retry(
        &mut self,
        desired: &BTreeSet<MappingKey>,
        alloc: &mut dyn AllocationSource,
        attempted: &mut BTreeSet<MappingKey>,
    ) -> (RetryTally, Vec<AllocationError>) {
        let mut tally = RetryTally::default();
        let mut errors = Vec::new();
        match alloc.retry_unallocated() {
            Ok(rows) => {
                for (key, allocation) in rows {
                    attempted.insert(key.clone());
                    self.harvest_retry(key, allocation, desired, &mut tally)
                        .await;
                }
            }
            Err(error) => errors.push(error),
        }
        (tally, errors)
    }

    async fn harvest_retry(
        &mut self,
        key: MappingKey,
        allocation: AllocationOutcome,
        desired: &BTreeSet<MappingKey>,
        tally: &mut RetryTally,
    ) {
        match allocation {
            AllocationOutcome::Bound { handle } => {
                let installable =
                    desired.contains(&key) && matches!(self.known.get(&key), Some(None));
                if !installable {
                    // Never install a listener for a key that is not desired
                    // (or already has one): release the stray handle at once.
                    handle.release();
                    tally.discarded.push(key);
                    return;
                }
                let port = handle.port();
                match self.registry.install(key.clone(), handle).await {
                    Ok(_) => {
                        self.known.insert(key.clone(), Some(port));
                        tally.retried.push((key, port));
                    }
                    Err(error) => tally
                        .failed
                        .push((key, AllocationError::new(error.to_string()))),
                }
            }
            AllocationOutcome::Failed { error } => tally.failed.push((key, error)),
            AllocationOutcome::Unbound | AllocationOutcome::Unchanged => {}
        }
    }
}
