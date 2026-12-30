//! Per-runtime scheduling of short SQL sections. The caller keeps its business
//! locks and exclusive connection for each attempt. Retryable callers wait
//! outside those locks and revalidate before competing for a turn.
//! Release the access guard before notifications, I/O, sleep or await.

mod pool;
mod queue;
pub(crate) mod retry;
#[cfg(test)]
mod tests;
pub(crate) use queue::Scheduler;

use std::io;
use std::ops::{Deref, DerefMut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use pool::{Metrics, Phase};
use queue::Lane;
use std::time::{Duration, Instant};

use rusqlite::{Connection, TransactionState};

use super::StorageError;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum Refusal {
    Closed,
    Dirty,
    Reentrant,
    Full,
    Space,
    Backlog,
    Waiting,
    Occupied,
    Expired,
    Timeout,
}

impl std::fmt::Display for Refusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "database scheduling refused: {self:?}")
    }
}

impl std::error::Error for Refusal {}

impl From<Refusal> for StorageError {
    fn from(reason: Refusal) -> Self {
        let kind = match reason {
            Refusal::Closed => io::ErrorKind::Interrupted,
            Refusal::Dirty => io::ErrorKind::InvalidData,
            Refusal::Space | Refusal::Backlog => io::ErrorKind::WouldBlock,
            Refusal::Full | Refusal::Reentrant | Refusal::Waiting | Refusal::Occupied => {
                io::ErrorKind::WouldBlock
            }
            Refusal::Timeout | Refusal::Expired => io::ErrorKind::TimedOut,
        };
        Self::Io(io::Error::new(kind, reason))
    }
}

pub(crate) fn refusal(error: &StorageError) -> Option<Refusal> {
    let StorageError::Io(error) = error else {
        return None;
    };
    error.get_ref()?.downcast_ref::<Refusal>().copied()
}

#[derive(Clone, Copy)]
struct Budget {
    deadline: Instant,
    first: bool,
}

impl Budget {
    fn check(self) -> Result<(), Refusal> {
        if !self.first && Instant::now() >= self.deadline {
            Err(Refusal::Expired)
        } else {
            Ok(())
        }
    }
}

// Preserve deadlines through synchronous trait callbacks without changing the
// public API. A scope is restored on unwind and never leaks to another poll.
tokio::task_local! {static BUDGET: Budget;}

fn current() -> Option<Budget> {
    BUDGET.try_with(|budget| *budget).ok()
}

pub(crate) fn until<T>(deadline: Instant, f: impl FnOnce() -> T) -> T {
    let deadline = current().map_or(deadline, |b| b.deadline.min(deadline));
    BUDGET.sync_scope(
        Budget {
            deadline,
            first: false,
        },
        f,
    )
}

/// Cover both an eager operation and subsequent polls after an async gate.
pub(crate) async fn until_async<T: std::future::Future>(
    deadline: tokio::time::Instant,
    start: impl FnOnce() -> T,
) -> T::Output {
    let deadline = deadline.into_std();
    let deadline = current().map_or(deadline, |b| b.deadline.min(deadline));
    let budget = Budget {
        deadline,
        first: false,
    };
    let future = BUDGET.sync_scope(budget, start);
    BUDGET.scope(budget, future).await
}

/// An applicant step can still try immediately after its wait budget expires.
pub(crate) fn first_attempt<T>(deadline: Instant, f: impl FnOnce() -> T) -> T {
    let budget = current().map_or(
        Budget {
            deadline,
            first: true,
        },
        |b| Budget {
            deadline: b.deadline.min(deadline),
            first: b.first,
        },
    );
    BUDGET.sync_scope(budget, f)
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Role {
    Directory,
    Enrollment,
    Sync,
    Health,
    Mapping,
}

#[derive(Debug)]
pub(crate) struct Database {
    scheduler: Arc<Scheduler>,
    role: Role,
    standalone: Option<pool::Slot>,
    released: Arc<AtomicBool>,
    #[cfg(test)]
    pub(crate) read_busy: Arc<AtomicBool>,
    #[cfg(test)]
    mapping_begin_busy: Option<tokio::sync::oneshot::Sender<Instant>>,
}

impl Database {
    pub(crate) fn attached(scheduler: &Arc<Scheduler>, role: Role) -> Self {
        Self {
            scheduler: Arc::clone(scheduler),
            role,
            standalone: None,
            released: Arc::default(),
            #[cfg(test)]
            read_busy: Arc::default(),
            #[cfg(test)]
            mapping_begin_busy: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn new(connection: Connection, scheduler: &Arc<Scheduler>, role: Role) -> Self {
        Self {
            standalone: Some(Mutex::new(Some(connection))),
            ..Self::attached(scheduler, role)
        }
    }

    pub(crate) fn isolated(connection: Connection, role: Role) -> Self {
        Self {
            standalone: Some(Mutex::new(Some(connection))),
            ..Self::attached(&Arc::default(), role)
        }
    }

    pub(crate) fn scheduler(&self) -> &Arc<Scheduler> {
        &self.scheduler
    }

    /// Shares the runtime role's read admission and lifetime.
    pub(crate) fn attached_reader(&self) -> Option<Self> {
        self.standalone.is_none().then(|| Self {
            scheduler: Arc::clone(&self.scheduler),
            role: self.role,
            standalone: None,
            released: Arc::clone(&self.released),
            #[cfg(test)]
            read_busy: Arc::clone(&self.read_busy),
            #[cfg(test)]
            mapping_begin_busy: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn observe_mapping_begin_busy(&mut self) -> tokio::sync::oneshot::Receiver<Instant> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        assert!(self.mapping_begin_busy.replace(sender).is_none());
        receiver
    }

    pub(crate) fn use_nonblocking_busy_policy(&self) -> rusqlite::Result<()> {
        if let Some(slot) = &self.standalone {
            let guard = slot.lock().expect("standalone database");
            let connection = guard.as_ref().ok_or(rusqlite::Error::InvalidQuery)?;
            connection.busy_timeout(Duration::ZERO)?;
        }
        Ok(())
    }

    pub(crate) fn close(self) -> rusqlite::Result<()> {
        self.release()
    }

    pub(crate) fn release(&self) -> rusqlite::Result<()> {
        self.released.store(true, Ordering::Release);
        if let Some(slot) = &self.standalone
            && let Some(connection) = slot.lock().unwrap_or_else(|e| e.into_inner()).take()
        {
            connection.close().map_err(|(_, error)| error)?;
        }
        Ok(())
    }

    pub(crate) fn read(&self) -> Result<Access<'_, &Connection>, StorageError> {
        let mut access = self.access(self.role.into(), true)?;
        let mut limit = Instant::now() + pool::SNAPSHOT_LIMIT;
        if let Some(budget) = access.budget
            && !budget.first
        {
            limit = limit.min(budget.deadline);
        }
        if self.standalone.is_none() {
            let queue = Arc::downgrade(&self.scheduler);
            access.connection_mut().progress_handler(
                1000,
                Some(move || {
                    let Some(queue) = queue.upgrade() else {
                        return true;
                    };
                    if Instant::now() < limit && queue.check().is_ok() {
                        return false;
                    }
                    if let Some(pool) = &queue.pool {
                        pool.metrics.snapshot_interrupted();
                    }
                    true
                }),
            )?;
            access.hooked = true;
        }
        access.check()?;
        access
            .execute_batch("BEGIN DEFERRED")
            .inspect_err(|e| access.sqlite(e))?;
        access.snapshot = true;
        #[cfg(test)]
        if self.read_busy.load(Ordering::Acquire) {
            return Err(rusqlite::Error::SqliteFailure(
                rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
                None,
            )
            .into());
        }
        // BEGIN alone does not establish the snapshot. Pin it now so every
        // statement in the lease sees the same committed main database.
        access
            .prepare_cached("SELECT 1 FROM main.sqlite_schema LIMIT 1")?
            .exists([])?;
        access.check()?;
        Ok(access)
    }

    /// Publication and projection updates share a writer with all other roles.
    /// Admission is independent of the coordinator's in-memory session state.
    pub(crate) fn directory_write(
        &self,
        startup: bool,
    ) -> Result<Access<'_, &mut Connection>, StorageError> {
        debug_assert!(matches!(self.role, Role::Sync));
        let request = if startup {
            queue::Request::Publication
        } else {
            self.role.into()
        };
        self.access(request, false)
    }

    pub(crate) fn write(&mut self) -> Result<Access<'_, &mut Connection>, StorageError> {
        self.access(self.role.into(), false)
    }

    fn access<C>(
        &self,
        request: queue::Request,
        read: bool,
    ) -> Result<Access<'_, C>, StorageError> {
        if self.released.load(Ordering::Acquire) {
            return Err(Refusal::Closed.into());
        }
        let budget = current();
        let lane = if read && self.standalone.is_none() {
            Lane::Reader
        } else {
            Lane::Writer
        };
        let turn = self.scheduler.acquire(lane, request, budget)?;
        let pool = self.scheduler.pool.as_ref();
        let slot = match &self.standalone {
            Some(slot) => slot,
            None => {
                let pool = pool.ok_or(Refusal::Closed)?;
                match lane {
                    Lane::Reader => &pool.readers[turn.index],
                    Lane::Writer => &pool.writer,
                }
            }
        };
        let guard = slot.lock().map_err(|_| Refusal::Dirty)?;
        if guard.is_none() || self.released.load(Ordering::Acquire) {
            return Err(Refusal::Closed.into());
        }
        let access = Access {
            guard,
            turn,
            budget,
            snapshot: false,
            hooked: false,
            since: Instant::now(),
            marker: std::marker::PhantomData,
        };
        if !idle(&access) {
            return Err(Refusal::Dirty.into());
        }
        access.check()?;
        if let Some(pool) = pool {
            let wal_bytes = pool.live_wal_bytes()?;
            access.check()?;
            if !read {
                pool.before_write(&access, &self.scheduler, wal_bytes)?;
                access.check()?;
            }
        }
        Ok(access)
    }
}

#[must_use]
pub(crate) struct Access<'a, C> {
    // Release the connection before returning its ticket.
    guard: MutexGuard<'a, Option<Connection>>,
    turn: queue::Turn<'a>,
    budget: Option<Budget>,
    snapshot: bool,
    hooked: bool,
    since: Instant,
    marker: std::marker::PhantomData<C>,
}

fn idle(connection: &Connection) -> bool {
    connection.is_autocommit()
        && matches!(
            connection.transaction_state(rusqlite::DEFAULT_NAME),
            Ok(TransactionState::None)
        )
}

fn observe_sqlite_boundary(metrics: &Metrics, phase: Phase, connection: &Connection) {
    // A successful BEGIN precedes each observed lease. The slot is exclusive
    // until cleanup, which can overwrite the last engine code. Calls through
    // Connection may clear earlier errors, and Rust-side errors have no code.
    // SAFETY: The borrowed connection is open and no other thread can use it.
    let code = unsafe { rusqlite::ffi::sqlite3_extended_errcode(connection.handle()) };
    metrics.sqlite_code(phase, code);
}

impl<C> Access<'_, C> {
    fn connection_mut(&mut self) -> &mut Connection {
        self.guard.as_mut().expect("checked out connection")
    }

    pub(crate) fn check(&self) -> Result<(), StorageError> {
        self.turn.check()?;
        if let Some(budget) = self.budget {
            budget.check()?;
        }
        Ok(())
    }

    fn metrics(&self) -> Option<&Metrics> {
        self.turn.scheduler.pool.as_ref().map(|pool| &pool.metrics)
    }

    fn sqlite(&self, error: &rusqlite::Error) {
        if let Some(metrics) = self.metrics() {
            metrics.sqlite(Phase::Snapshot, error);
        }
    }
}

impl Access<'_, &mut Connection> {
    pub(crate) fn begin_immediate(&mut self) -> rusqlite::Result<Write<'_>> {
        self.start_transaction()
    }

    // The access guard owns a single idle connection. Mapping retries also
    // need to inspect its autocommit state when BEGIN fails.
    fn start_transaction(&self) -> rusqlite::Result<Write<'_>> {
        let metrics = self.metrics();
        let start = Instant::now();
        let result =
            rusqlite::Transaction::new_unchecked(self, rusqlite::TransactionBehavior::Immediate);
        if let Some(metrics) = metrics {
            metrics.record(Phase::Begin, start.elapsed());
            if let Err(error) = &result {
                metrics.sqlite(Phase::Begin, error);
            }
        }
        let tx = result?;
        retry::transaction_started();
        Ok(Write {
            tx: Some(tx),
            metrics,
            start: Instant::now(),
        })
    }
}

impl<C> Deref for Access<'_, C> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        self.guard.as_ref().expect("checked out connection")
    }
}

impl DerefMut for Access<'_, &mut Connection> {
    fn deref_mut(&mut self) -> &mut Connection {
        self.connection_mut()
    }
}

impl<C> Drop for Access<'_, C> {
    fn drop(&mut self) {
        if self.snapshot
            && let Some(metrics) = self.metrics()
        {
            observe_sqlite_boundary(metrics, Phase::Snapshot, self);
        }
        if self.hooked
            && let Err(error) = self
                .connection_mut()
                .progress_handler(0, None::<fn() -> bool>)
        {
            self.sqlite(&error);
            self.turn.quarantine();
        }
        if self.snapshot {
            if !self.is_autocommit()
                && let Err(error) = self.execute_batch("ROLLBACK")
            {
                self.sqlite(&error);
                self.turn.quarantine();
            }
            if let Some(metrics) = self.metrics() {
                metrics.record(Phase::Snapshot, self.since.elapsed());
            }
        }
        if !idle(self) {
            self.turn.quarantine();
        }
    }
}

/// Track write settlement without replaying SQL or altering error mapping.
pub(crate) struct Write<'a> {
    tx: Option<rusqlite::Transaction<'a>>,
    metrics: Option<&'a Metrics>,
    start: Instant,
}

impl<'a> Deref for Write<'a> {
    type Target = rusqlite::Transaction<'a>;
    fn deref(&self) -> &Self::Target {
        self.tx.as_ref().expect("open transaction")
    }
}

impl<'a> Write<'a> {
    pub(crate) fn standalone(tx: rusqlite::Transaction<'a>) -> Self {
        Self {
            tx: Some(tx),
            metrics: None,
            start: Instant::now(),
        }
    }

    pub(crate) fn commit(mut self) -> rusqlite::Result<()> {
        let tx = self.tx.take().expect("open transaction");
        let Some(metrics) = self.metrics else {
            return tx.commit();
        };
        self.observe_body(&tx, metrics);
        let start = Instant::now();
        let result = tx.execute_batch("COMMIT");
        metrics.record(Phase::Commit, start.elapsed());
        if let Err(error) = &result {
            metrics.sqlite(Phase::Commit, error);
            Self::rollback(tx, metrics);
        }
        result
    }

    fn observe_body(&self, tx: &Connection, metrics: &Metrics) {
        metrics.record(Phase::Body, self.start.elapsed());
        observe_sqlite_boundary(metrics, Phase::Body, tx);
    }

    fn rollback(mut tx: rusqlite::Transaction<'_>, metrics: &Metrics) {
        if tx.is_autocommit() {
            return;
        }
        // Preserve the transaction's single rollback attempt and expose its
        // result before the access guard checks whether the slot is reusable.
        tx.set_drop_behavior(rusqlite::DropBehavior::Ignore);
        let start = Instant::now();
        let result = tx.rollback();
        metrics.record(Phase::Rollback, start.elapsed());
        if let Err(error) = result {
            metrics.sqlite(Phase::Rollback, &error);
        }
    }
}

impl Drop for Write<'_> {
    fn drop(&mut self) {
        if let Some(tx) = self.tx.take()
            && let Some(metrics) = self.metrics
        {
            self.observe_body(&tx, metrics);
            Self::rollback(tx, metrics);
        }
    }
}
