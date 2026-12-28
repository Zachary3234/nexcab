//! Per-runtime scheduling of short SQL sections. The caller keeps its business
//! locks and exclusive connection for each attempt. Retryable callers wait
//! outside those locks and revalidate before competing for a turn.
//! Release the access guard before notifications, I/O, sleep or await.

mod queue;
pub(crate) mod retry;
#[cfg(test)]
mod tests;
pub(crate) use queue::Scheduler;

use std::io;
use std::ops::{Deref, DerefMut};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rusqlite::{Connection, TransactionState};

use super::StorageError;

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub(crate) enum Refusal {
    Closed,
    Dirty,
    Reentrant,
    Full,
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
    connection: Connection,
    scheduler: Arc<Scheduler>,
    role: Role,
    #[cfg(test)]
    mapping_begin_busy: Option<tokio::sync::oneshot::Sender<Instant>>,
    // A detached worker may still be settling a real transaction. The
    // database registration and single-instance lock outlive its handle.
    files: Option<Arc<crate::runtime::RuntimeFiles>>,
}

impl Database {
    pub(crate) fn new(connection: Connection, scheduler: &Arc<Scheduler>, role: Role) -> Self {
        Self {
            connection,
            scheduler: Arc::clone(scheduler),
            role,
            #[cfg(test)]
            mapping_begin_busy: None,
            files: scheduler.files.upgrade(),
        }
    }

    pub(crate) fn isolated(connection: Connection, role: Role) -> Self {
        Self::new(connection, &Arc::default(), role)
    }

    pub(crate) fn scheduler(&self) -> &Arc<Scheduler> {
        &self.scheduler
    }

    #[cfg(test)]
    pub(crate) fn observe_mapping_begin_busy(&mut self) -> tokio::sync::oneshot::Receiver<Instant> {
        let (sender, receiver) = tokio::sync::oneshot::channel();
        assert!(self.mapping_begin_busy.replace(sender).is_none());
        receiver
    }

    pub(crate) fn use_nonblocking_busy_policy(&self) -> rusqlite::Result<()> {
        self.connection.busy_timeout(Duration::ZERO)
    }

    pub(crate) fn close(self) -> rusqlite::Result<()> {
        self.connection.close().map_err(|(_, error)| error)
    }

    pub(crate) fn release(&mut self) -> rusqlite::Result<()> {
        let old = std::mem::replace(&mut self.connection, Connection::open_in_memory()?);
        let result = old.close().map_err(|(_, error)| error);
        self.files = None;
        result
    }

    pub(crate) fn read(&self) -> Result<Access<'_, &Connection>, StorageError> {
        Access::new(&self.connection, &self.scheduler, self.role.into())
    }

    pub(crate) fn startup_publication(
        &mut self,
    ) -> Result<Access<'_, &mut Connection>, StorageError> {
        debug_assert!(matches!(self.role, Role::Sync));
        Access::new(
            &mut self.connection,
            &self.scheduler,
            queue::Request::Publication,
        )
    }

    pub(crate) fn write(&mut self) -> Result<Access<'_, &mut Connection>, StorageError> {
        Access::new(&mut self.connection, &self.scheduler, self.role.into())
    }
}

#[must_use]
pub(crate) struct Access<'a, C: Deref<Target = Connection>> {
    connection: C,
    turn: queue::Turn<'a>,
    budget: Option<Budget>,
}

fn idle(connection: &Connection) -> bool {
    connection.is_autocommit()
        && matches!(
            connection.transaction_state(rusqlite::DEFAULT_NAME),
            Ok(TransactionState::None)
        )
}

impl<'a, C: Deref<Target = Connection>> Access<'a, C> {
    fn new(
        connection: C,
        scheduler: &'a Arc<Scheduler>,
        request: queue::Request,
    ) -> Result<Self, StorageError> {
        let budget = current();
        let turn = scheduler.acquire(request, budget)?;
        let access = Self {
            connection,
            turn,
            budget,
        };
        if !idle(&access.connection) {
            return Err(Refusal::Dirty.into());
        }
        Ok(access)
    }

    /// Call after preflight and immediately before starting a write.
    pub(crate) fn check(&self) -> Result<(), StorageError> {
        self.turn.check()?;
        if let Some(budget) = self.budget {
            budget.check()?;
        }
        Ok(())
    }

    pub(crate) fn quarantine(&self) {
        self.turn.quarantine();
    }
}

impl Access<'_, &mut Connection> {
    /// Mark the whole attempt non-repeatable as soon as BEGIN succeeds.
    pub(crate) fn begin_immediate(&mut self) -> rusqlite::Result<rusqlite::Transaction<'_>> {
        let tx = self
            .connection
            .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        retry::transaction_started();
        Ok(tx)
    }
}

impl<C: Deref<Target = Connection>> Deref for Access<'_, C> {
    type Target = Connection;
    fn deref(&self) -> &Connection {
        &self.connection
    }
}

impl<C: DerefMut<Target = Connection>> DerefMut for Access<'_, C> {
    fn deref_mut(&mut self) -> &mut Connection {
        &mut self.connection
    }
}

impl<C: Deref<Target = Connection>> Drop for Access<'_, C> {
    fn drop(&mut self) {
        // Even a consumed rusqlite transaction can leave a lock if its
        // rollback failed. Seal before the next waiter can run.
        if !idle(&self.connection) {
            self.quarantine();
        }
    }
}
