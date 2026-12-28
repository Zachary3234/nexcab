//! Bounded FIFO for the five connections of a running daemon.

use std::collections::VecDeque;
use std::sync::{
    Arc, Condvar, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, ThreadId};
use std::time::Instant;

use crate::runtime::RuntimeFiles;
use nexcab_gateway::{StopCause, StopCoordinator};

use super::{Refusal, Role, retry};

// Waiting outside business locks allows several callers on a single role.
// Keep capacity for the one mapping worker and, until the daemon publishes,
// for its startup thread. A slot never grants priority over a FIFO waiter.
const CAPACITY: usize = 5;
const MAPPING: usize = CAPACITY - 1;
const PUBLICATION: usize = MAPPING - 1;

#[derive(Clone, Copy)]
pub(super) enum Request {
    Ordinary,
    Mapping,
    Publication,
}

impl From<Role> for Request {
    fn from(role: Role) -> Self {
        match role {
            Role::Mapping => Self::Mapping,
            _ => Self::Ordinary,
        }
    }
}

#[derive(Default, Debug)]
struct State {
    owner: Option<ThreadId>,
    waiting: VecDeque<ThreadId>,
    occupied: [bool; CAPACITY],
    published: bool,
    sealed: Option<Refusal>,
    starting: Option<Instant>,
}

impl State {
    fn slot(&self, request: Request, daemon: bool) -> Result<usize, Refusal> {
        let mut range = match request {
            Request::Mapping => MAPPING..CAPACITY,
            Request::Publication if daemon && !self.published => PUBLICATION..MAPPING,
            _ if daemon && !self.published => 0..PUBLICATION,
            _ => 0..MAPPING,
        };
        range.find(|&i| !self.occupied[i]).ok_or(Refusal::Full)
    }
}

/// The listener owner must accept the whole startup, including its worker.
/// Dropping an outstanding handoff cancels the entire instance.
#[must_use]
pub(crate) struct Startup(Option<Arc<Scheduler>>);

impl Startup {
    pub(crate) fn accept(mut self) -> Result<(), Refusal> {
        {
            let scheduler = self.0.as_ref().unwrap();
            let mut state = scheduler.state.lock().expect("database queue");
            if let Some(error) = scheduler.refusal(&state) {
                return Err(error);
            }
            state.starting = None;
        }
        self.0 = None;
        Ok(())
    }
}

impl Drop for Startup {
    fn drop(&mut self) {
        if let Some(scheduler) = &self.0 {
            scheduler.close();
        }
    }
}

#[derive(Default)]
pub(crate) struct Scheduler {
    state: Mutex<State>,
    changed: Condvar,
    available: tokio::sync::Notify,
    process: OnceLock<Arc<StopCoordinator>>,
    node_failed: OnceLock<Arc<AtomicBool>>,
    pub(super) files: std::sync::Weak<RuntimeFiles>,
}

impl std::fmt::Debug for Scheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scheduler")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

#[must_use]
// A turn belongs to its acquiring thread and must not travel with a future.
pub(super) struct Turn<'a>(
    &'a Scheduler,
    usize,
    std::marker::PhantomData<std::rc::Rc<()>>,
);

impl Scheduler {
    pub(crate) fn for_files(files: &Arc<RuntimeFiles>) -> Self {
        Self {
            files: Arc::downgrade(files),
            ..Self::default()
        }
    }

    pub(crate) fn observe_stop(&self, process: Arc<StopCoordinator>) {
        assert!(self.process.set(process).is_ok());
    }

    pub(crate) fn observe_node(&self, flag: Arc<AtomicBool>) {
        assert!(self.node_failed.set(flag).is_ok());
    }

    pub(crate) fn startup(self: &Arc<Self>, deadline: Instant) -> Startup {
        let mut state = self.state.lock().expect("database queue");
        assert!(state.starting.replace(deadline).is_none());
        Startup(Some(Arc::clone(self)))
    }

    fn refusal(&self, state: &State) -> Option<Refusal> {
        if let Some(reason) = state.sealed {
            return Some(reason);
        }
        // The process signal handler only writes an atomic flag. Never call
        // a user-provided stop predicate while holding the queue lock.
        if let Some(process) = self.process.get() {
            if crate::app::shutdown_requested() {
                process.request_stop(StopCause::Signal);
            }
            if process.is_stopped() || process.has_failure() || process.thread_exited() {
                return Some(Refusal::Closed);
            }
        }
        if self
            .node_failed
            .get()
            .is_some_and(|flag| flag.load(Ordering::Acquire))
        {
            return Some(Refusal::Closed);
        }
        state
            .starting
            .is_some_and(|deadline| Instant::now() >= deadline)
            .then_some(Refusal::Expired)
    }

    #[cfg(test)]
    pub(super) fn enter(
        &self,
        limit: Instant,
        budget: Option<super::Budget>,
    ) -> Result<Turn<'_>, Refusal> {
        self.enter_inner(Request::Ordinary, limit, budget, None)
    }

    pub(super) fn acquire(
        self: &Arc<Self>,
        request: Request,
        budget: Option<super::Budget>,
    ) -> Result<Turn<'_>, Refusal> {
        self.enter_inner(request, retry::fallback(request), budget, Some(self))
    }

    pub(crate) fn published(&self) {
        self.state.lock().expect("database queue").published = true;
    }

    fn enter_inner(
        &self,
        request: Request,
        limit: Instant,
        budget: Option<super::Budget>,
        queue: Option<&Arc<Self>>,
    ) -> Result<Turn<'_>, Refusal> {
        let caller = thread::current().id();
        let mut state = self.state.lock().expect("database queue");
        if let Some(reason) = self.refusal(&state) {
            return Err(reason);
        }
        if state.owner == Some(caller) {
            return Err(Refusal::Reentrant);
        }
        let slot = state.slot(request, self.process.get().is_some())?;
        let idle = state.owner.is_none() && state.waiting.is_empty();
        if idle && let Some(budget) = budget {
            budget.check()?;
        }
        state.occupied[slot] = true;
        if idle {
            state.owner = Some(caller);
            return Ok(Turn(self, slot, std::marker::PhantomData));
        }
        // Never retain a turn across a business-lock reacquisition or await.
        // The caller retries admission only after dropping all of its guards.
        if let Some(queue) = queue
            && retry::defer(queue, slot)
        {
            return Err(Refusal::Waiting);
        }
        let deadline = budget.map_or(limit, |b| b.deadline.min(limit));
        state.waiting.push_back(caller);
        loop {
            let now = Instant::now();
            let refused = self.refusal(&state);
            if refused.is_some() || now >= deadline {
                state.waiting.retain(|id| *id != caller);
                state.occupied[slot] = false;
                drop(state);
                self.wake();
                let timeout = if budget.is_some_and(|b| now >= b.deadline) {
                    Refusal::Expired
                } else {
                    Refusal::Timeout
                };
                return Err(refused.unwrap_or(timeout));
            }
            if state.owner.is_none() && state.waiting.front() == Some(&caller) {
                state.waiting.pop_front();
                state.owner = Some(caller);
                return Ok(Turn(self, slot, std::marker::PhantomData));
            }
            // The admin thread can itself be waiting for a mapping reply, so
            // observing process stop cannot depend on it reaching finalize.
            let wake = state.starting.map_or(deadline, |end| end.min(deadline));
            state = self
                .changed
                .wait_timeout(
                    state,
                    wake.saturating_duration_since(now).min(retry::INTERVAL),
                )
                .expect("database queue")
                .0;
        }
    }

    pub(crate) fn check(&self) -> Result<(), Refusal> {
        self.refusal(&self.state.lock().expect("database queue"))
            .map_or(Ok(()), Err)
    }

    fn wake(&self) {
        self.changed.notify_all();
        self.available.notify_waiters();
    }

    pub(crate) fn close(&self) {
        self.state
            .lock()
            .expect("database queue")
            .sealed
            .get_or_insert(Refusal::Closed);
        self.wake();
    }

    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        let state = self.state.lock().unwrap();
        state.occupied.into_iter().filter(|used| *used).count() - usize::from(state.owner.is_some())
    }
}

impl Turn<'_> {
    pub(super) fn check(&self) -> Result<(), Refusal> {
        self.0.check()
    }

    pub(super) fn quarantine(&self) {
        self.0.state.lock().expect("database queue").sealed = Some(Refusal::Dirty);
        self.0.wake();
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut state = self.0.state.lock().expect("database queue");
        state.owner = None;
        state.occupied[self.1] = false;
        if thread::panicking() {
            state.sealed = Some(Refusal::Dirty);
        }
        drop(state);
        self.0.wake();
    }
}

/// A bounded interest in an idle queue, never a reservation. A reserved
/// turn here could deadlock a synchronous caller holding a business lock.
pub(super) struct Waiting(pub(super) Arc<Scheduler>, pub(super) usize);

impl Drop for Waiting {
    fn drop(&mut self) {
        self.0.state.lock().expect("database queue").occupied[self.1] = false;
    }
}

impl Waiting {
    fn ready(&self, state: &State, end: Instant) -> Result<bool, Refusal> {
        if let Some(reason) = self.0.refusal(state) {
            return Err(reason);
        }
        if Instant::now() >= end {
            return Err(Refusal::Expired);
        }
        Ok(state.owner.is_none() && state.waiting.is_empty())
    }

    pub(super) fn wait(self, end: Instant, stop: &impl Fn() -> bool) -> Result<(), Refusal> {
        loop {
            if stop() {
                return Err(Refusal::Closed);
            }
            let state = self.0.state.lock().expect("database queue");
            if self.ready(&state, end)? {
                return Ok(());
            }
            let delay = retry::delay(end);
            drop(
                self.0
                    .changed
                    .wait_timeout(state, delay)
                    .expect("database queue"),
            );
        }
    }

    pub(super) async fn wait_async(
        self,
        end: Instant,
        stop: &impl Fn() -> bool,
    ) -> Result<(), Refusal> {
        loop {
            if stop() {
                return Err(Refusal::Closed);
            }
            // Subscribe before the check, including when the holder just
            // finished. Atomic signal flags alone do not notify the queue.
            let wake = self.0.available.notified();
            if self.ready(&self.0.state.lock().expect("database queue"), end)? {
                return Ok(());
            }
            let _ = tokio::time::timeout(retry::delay(end), wake).await;
        }
    }
}
