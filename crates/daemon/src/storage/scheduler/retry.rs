//! One wait policy for the existing retryable operations. Keep all guards
//! inside the attempt. A transaction that started must never be replayed.

use std::cell::Cell;
use std::sync::{Arc, Mutex, MutexGuard, TryLockError};
use std::time::{Duration, Instant};

use super::{
    Refusal, Scheduler, current, first_attempt,
    queue::{Request, Waiting},
    until, until_async,
};
use crate::storage::{StorageError, TempPolicy, verify_write_preconditions};
use rusqlite::{Transaction, TransactionBehavior};

pub(crate) const DEFAULT_WAIT: Duration = Duration::from_secs(5);
pub(super) const INTERVAL: Duration = Duration::from_millis(5);
const INLINE_LIMIT: Duration = Duration::from_millis(60);
const BIND_WAIT: Duration = Duration::from_millis(50);

pub(super) fn fallback(request: Request) -> Instant {
    Instant::now()
        + match request {
            // The dedicated worker also has to read and refresh its TEMP fence.
            Request::Mapping => DEFAULT_WAIT,
            _ => INLINE_LIMIT,
        }
}

pub(super) fn delay(end: Instant) -> Duration {
    INTERVAL.min(end.saturating_duration_since(Instant::now()))
}

/// The peer event loop must keep running while authority is unknown.
/// Wake at the deadline and allow recovery checks after it has passed.
pub(crate) fn next_wake(
    now: tokio::time::Instant,
    deadline: tokio::time::Instant,
) -> tokio::time::Instant {
    let wake = now + INTERVAL;
    if now < deadline {
        wake.min(deadline)
    } else {
        wake
    }
}

pub(crate) fn busy(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
    )
}

pub(crate) trait Failure: From<StorageError> {
    fn contended(&self) -> bool;
    fn refusal(&self) -> Option<Refusal>;
}

// An eager trait callback and each poll of its future share this scope. No
// attempt state is inherited by unrelated tasks running on the same thread.
#[derive(Default)]
enum Phase {
    #[default]
    Before,
    Waiting(Waiting),
    Started,
}

tokio::task_local! { static PHASE: Cell<Phase>; }

pub(super) fn defer(queue: &Arc<Scheduler>, index: usize) -> bool {
    PHASE
        .try_with(|slot| match slot.take() {
            Phase::Before => {
                slot.set(Phase::Waiting(Waiting(Arc::clone(queue), index)));
                true
            }
            other => {
                slot.set(other);
                false
            }
        })
        .unwrap_or(false)
}

pub(super) fn transaction_started() {
    let _ = PHASE.try_with(|slot| slot.set(Phase::Started));
}

/// Reacquire an enrollment guard without letting a retry block past its budget.
pub(crate) fn lock<T>(store: &Mutex<T>, repeated: bool) -> Result<MutexGuard<'_, T>, StorageError> {
    if !repeated {
        return Ok(store.lock().expect("enrollment store"));
    }
    match store.try_lock() {
        Err(TryLockError::WouldBlock) => Err(Refusal::Occupied.into()),
        result => Ok(result.expect("enrollment store")),
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Limit {
    Until(Instant),
    // The applicant's steps share a wait window but keep an immediate first try.
    First(Instant),
    // The receiver's external contention budget starts at its first failed BEGIN.
    Binding,
}

struct Attempts<E> {
    deadline: Instant,
    limit: Limit,
    last: Option<E>,
    repeated: bool,
}

impl<E: Failure> Attempts<E> {
    fn new(limit: Limit) -> Self {
        let end = match limit {
            Limit::Until(end) | Limit::First(end) => end,
            Limit::Binding => Instant::now() + INLINE_LIMIT,
        };
        Self {
            deadline: current().map_or(end, |outer| end.min(outer.deadline)),
            limit,
            last: None,
            repeated: false,
        }
    }

    fn denied(&mut self, reason: Refusal) -> E {
        if matches!(
            reason,
            Refusal::Closed | Refusal::Expired | Refusal::Timeout
        ) && let Some(error) = self.last.take()
        {
            return error;
        }
        StorageError::from(reason).into()
    }

    // The process can stop between the caller's last check and admission.
    // Let the caller observe cancellation outside the locks before replacing
    // a scheduling rejection with the previous SQLite failure.
    fn interrupted(&mut self, reason: Refusal, stop: &impl Fn() -> bool) -> E {
        if matches!(reason, Refusal::Closed | Refusal::Expired) && stop() {
            return self.denied(Refusal::Closed);
        }
        self.denied(reason)
    }

    // Some waits are woken by the local queue. Only external contention and
    // reacquiring an occupied store after a retry need a timed backoff.
    fn wait_for(
        &mut self,
        err: E,
        phase: Phase,
        stop: &impl Fn() -> bool,
        report: impl FnOnce(&E),
    ) -> Result<Option<Waiting>, E> {
        if !self.repeated && matches!(self.limit, Limit::Binding) {
            // Only time spent waiting for admission counts before the first
            // failed BEGIN. The first call kept any outer request deadline.
            let end = Instant::now() + INLINE_LIMIT;
            self.deadline = current().map_or(end, |outer| end.min(outer.deadline));
        }
        self.repeated = true;
        match (phase, err.refusal()) {
            (Phase::Waiting(waiter), Some(Refusal::Waiting)) => return Ok(Some(waiter)),
            (Phase::Before, Some(Refusal::Occupied)) => {}
            (Phase::Before, None) if err.contended() => {
                if self.last.is_none() {
                    if let Limit::Binding = self.limit {
                        let end = Instant::now() + BIND_WAIT;
                        self.deadline = current().map_or(end, |outer| end.min(outer.deadline));
                    }
                    report(&err);
                }
                self.last = Some(err);
            }
            (Phase::Before, Some(reason @ (Refusal::Closed | Refusal::Expired))) => {
                return Err(self.interrupted(reason, stop));
            }
            _ => return Err(err),
        }
        Ok(None)
    }

    fn check(&mut self, stop: &impl Fn() -> bool) -> Result<(), E> {
        if stop() {
            Err(self.denied(Refusal::Closed))
        } else if Instant::now() >= self.deadline {
            Err(self.denied(Refusal::Expired))
        } else {
            Ok(())
        }
    }
}

pub(crate) fn blocking<T, E: Failure>(
    limit: Limit,
    stop: impl Fn() -> bool,
    report: impl Fn(&E),
    mut operation: impl FnMut(bool) -> Result<T, E>,
) -> Result<T, E> {
    let mut state = Attempts::new(limit);
    loop {
        let (result, phase) = PHASE.sync_scope(Cell::default(), || {
            let call = || operation(state.repeated);
            let result = if !state.repeated && matches!(limit, Limit::First(_)) {
                first_attempt(state.deadline, call)
            } else {
                until(state.deadline, call)
            };
            (result, PHASE.with(Cell::take))
        });
        let error = match result {
            Ok(value) => return Ok(value),
            Err(error) => error,
        };
        if let Some(waiter) = state.wait_for(error, phase, &stop, &report)? {
            waiter
                .wait(state.deadline, &stop)
                .map_err(|reason| state.interrupted(reason, &stop))?;
        } else {
            state.check(&stop)?;
            std::thread::sleep(delay(state.deadline));
        }
        state.check(&stop)?;
    }
}

pub(crate) async fn asynchronous<T, E: Failure, F: Future<Output = Result<T, E>>>(
    limit: Limit,
    stop: impl Fn() -> bool,
    mut operation: impl FnMut(bool) -> F,
) -> Result<T, E> {
    let mut state = Attempts::new(limit);
    loop {
        if Instant::now() >= state.deadline {
            return Err(state.denied(Refusal::Expired));
        }
        let wait = {
            let (result, phase) = PHASE
                .scope(Cell::default(), async {
                    let result = if !state.repeated && matches!(limit, Limit::Binding) {
                        operation(false).await
                    } else {
                        until_async(state.deadline.into(), || operation(state.repeated)).await
                    };
                    (result, PHASE.with(Cell::take))
                })
                .await;
            match result {
                Ok(value) => return Ok(value),
                Err(error) => state.wait_for(error, phase, &stop, |_| {})?,
            }
        };
        if let Some(waiter) = wait {
            waiter
                .wait_async(state.deadline, &stop)
                .await
                .map_err(|reason| state.interrupted(reason, &stop))?;
        } else {
            state.check(&stop)?;
            tokio::time::sleep(delay(state.deadline)).await;
        }
        state.check(&stop)?;
    }
}

/// A dedicated mapping worker owns this connection and can wait in FIFO
/// order. SQLite keeps its original policy for the body and COMMIT. Only
/// an ordinary BUSY on BEGIN with no open transaction can release and retry.
pub(crate) fn mapping_write<T, E, F>(
    database: &mut super::Database,
    mut refused: impl FnMut(StorageError, Option<rusqlite::Error>) -> F,
    operation: impl FnOnce(Transaction<'_>) -> Result<T, E>,
) -> Result<T, E>
where
    E: From<F>,
    F: From<rusqlite::Error>,
{
    let end = Instant::now() + DEFAULT_WAIT;
    until(end, || {
        let deadline = current().expect("mapping budget").deadline;
        let mut previous = None;
        loop {
            #[cfg(test)]
            let busy_at;
            {
                let access = database
                    .write()
                    .map_err(|error| refused(error, previous.take()))?;
                verify_write_preconditions(&access, TempPolicy::TcpFence)
                    .map_err(|error| refused(error, None))?;
                let busy_ms: u32 = access
                    .pragma_query_value(None, "busy_timeout", |row| row.get(0))
                    .map_err(F::from)?;
                access.busy_timeout(Duration::ZERO).map_err(F::from)?;
                // Unique database access and preflight exclude nested transactions.
                // A shared borrow lets us restore the handler even if BEGIN failed.
                let begin = access
                    .check()
                    .map(|()| Transaction::new_unchecked(&access, TransactionBehavior::Immediate));
                if let Err(error) = access.busy_timeout(Duration::from_millis(busy_ms.into())) {
                    access.quarantine();
                    return Err(match begin {
                        Err(reason) => refused(reason, previous),
                        Ok(Err(begin)) => F::from(begin),
                        Ok(Ok(_)) => F::from(error),
                    }
                    .into());
                }
                match begin.map_err(|error| refused(error, previous.take()))? {
                    Ok(transaction) => return operation(transaction),
                    Err(error)
                        if matches!(&error, rusqlite::Error::SqliteFailure(code, _)
                        if code.extended_code.get() == rusqlite::ffi::SQLITE_BUSY)
                            && super::idle(&access) =>
                    {
                        #[cfg(test)]
                        {
                            busy_at = Instant::now();
                        }
                        previous = Some(error)
                    }
                    Err(error) => return Err(F::from(error).into()),
                }
            }
            #[cfg(test)]
            if let Some(sender) = database.mapping_begin_busy.take() {
                let _ = sender.send(busy_at);
            }
            std::thread::sleep(delay(deadline));
        }
    })
}
