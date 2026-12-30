//! Admission metadata only. No connection or filesystem I/O under this lock.

use std::collections::VecDeque;
use std::sync::{
    Arc, Condvar, Mutex, OnceLock,
    atomic::{AtomicBool, Ordering},
};
use std::thread::{self, ThreadId};
use std::time::Instant;

use nexcab_gateway::{StopCause, StopCoordinator};

use super::{Budget, Refusal, Role, pool::Pool, retry};

pub(super) const READERS: usize = 4;
const WRITE_CAPACITY: usize = 5;
const READ_CAPACITY: usize = READERS + 5;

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

#[derive(Clone, Copy, Debug)]
pub(super) enum Lane {
    Writer,
    Reader,
}

pub(super) enum Admission {
    Acquired,
    Notified,
    Refused(Refusal),
    Cancelled,
}

#[derive(Debug)]
struct Line {
    active: Vec<Option<(ThreadId, Instant)>>,
    waiting: VecDeque<ThreadId>,
    occupied: Vec<bool>,
}

impl Line {
    fn new(concurrency: usize, capacity: usize) -> Self {
        Self {
            active: vec![None; concurrency],
            occupied: vec![false; capacity],
            waiting: VecDeque::new(),
        }
    }

    // Reserve admission, never priority, for the mapping worker and startup.
    fn slot(&self, request: Request, starting: bool) -> Option<usize> {
        let mapping = self.occupied.len() - 1;
        let mut range = match request {
            Request::Mapping => mapping..mapping + 1,
            Request::Publication if starting => mapping - 1..mapping,
            _ if starting => 0..mapping - 1,
            _ => 0..mapping,
        };
        range.find(|&i| !self.occupied[i])
    }

    fn idle(&self) -> Option<usize> {
        self.active.iter().position(Option::is_none)
    }

    fn holds(&self, caller: ThreadId) -> bool {
        self.active.iter().flatten().any(|(id, _)| *id == caller)
    }

    #[cfg(test)]
    fn queued(&self) -> usize {
        self.occupied.iter().filter(|used| **used).count() - self.active.iter().flatten().count()
    }
}

#[derive(Debug)]
struct State {
    writer: Line,
    reader: Line,
    published: bool,
    sealed: Option<Refusal>,
    starting: Option<Instant>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            writer: Line::new(1, WRITE_CAPACITY),
            reader: Line::new(READERS, READ_CAPACITY),
            published: false,
            sealed: None,
            starting: None,
        }
    }
}

impl State {
    fn line(&mut self, lane: Lane) -> &mut Line {
        match lane {
            Lane::Writer => &mut self.writer,
            Lane::Reader => &mut self.reader,
        }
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
    pub(super) pool: Option<Pool>,
}

impl std::fmt::Debug for Scheduler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Scheduler")
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

#[derive(Clone, Copy)]
pub(super) struct Ticket {
    lane: Lane,
    slot: usize,
}

// A turn belongs to its acquiring thread and must not travel with a future.
#[must_use]
pub(super) struct Turn<'a> {
    pub(super) scheduler: &'a Scheduler,
    pub(super) index: usize,
    ticket: Ticket,
    _local: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl Scheduler {
    pub(super) fn pooled(pool: Pool) -> Self {
        Self {
            pool: Some(pool),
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

    fn idle(&self, lane: Lane, line: &Line) -> Option<usize> {
        if matches!(lane, Lane::Reader)
            && self.pool.as_ref().is_some_and(Pool::throttled)
            && line.active.iter().any(Option::is_some)
        {
            None
        } else {
            line.idle()
        }
    }

    #[cfg(test)]
    pub(super) fn enter(
        &self,
        limit: Instant,
        budget: Option<Budget>,
    ) -> Result<Turn<'_>, Refusal> {
        self.enter_inner(Lane::Writer, Request::Ordinary, limit, budget, None)
    }

    pub(super) fn acquire(
        self: &Arc<Self>,
        lane: Lane,
        request: Request,
        budget: Option<Budget>,
    ) -> Result<Turn<'_>, Refusal> {
        let started = Instant::now();
        let result = self.enter_inner(lane, request, retry::fallback(request), budget, Some(self));
        if let Some(pool) = &self.pool {
            let outcome = match result.as_ref() {
                Ok(_) => Admission::Acquired,
                // The deferred ticket records the outcome when its wait ends.
                Err(Refusal::Waiting) => return result,
                Err(reason) => Admission::Refused(*reason),
            };
            pool.metrics.admission(lane, started.elapsed(), outcome);
        }
        result
    }

    pub(crate) fn published(&self) {
        self.state.lock().expect("database queue").published = true;
    }

    pub(super) fn oldest(&self) -> Option<Instant> {
        self.state
            .lock()
            .expect("database queue")
            .reader
            .active
            .iter()
            .flatten()
            .map(|(_, since)| *since)
            .min()
    }

    fn enter_inner(
        &self,
        lane: Lane,
        request: Request,
        limit: Instant,
        budget: Option<Budget>,
        queue: Option<&Arc<Self>>,
    ) -> Result<Turn<'_>, Refusal> {
        let caller = thread::current().id();
        let mut state = self.state.lock().expect("database queue");
        if let Some(reason) = self.refusal(&state) {
            return Err(reason);
        }
        if state.writer.holds(caller) || state.reader.holds(caller) {
            return Err(Refusal::Reentrant);
        }
        if let Some(budget) = budget {
            budget.check()?;
        }
        let reserve =
            matches!(lane, Lane::Writer) && self.process.get().is_some() && !state.published;
        let line = state.line(lane);
        let slot = line.slot(request, reserve).ok_or(Refusal::Full)?;
        let ticket = Ticket { lane, slot };
        let mut immediate = self.idle(lane, line).is_some() && line.waiting.is_empty();
        line.occupied[slot] = true;
        // Never reserve a turn while reacquiring business locks or awaiting.
        if !immediate
            && let Some(queue) = queue
            && retry::defer(queue, ticket)
        {
            return Err(Refusal::Waiting);
        }
        let deadline = budget.map_or(limit, |b| b.deadline.min(limit));
        line.waiting.push_back(caller);
        loop {
            let now = Instant::now();
            let refused = self.refusal(&state);
            let wake = state.starting.map_or(deadline, |end| end.min(deadline));
            let line = state.line(lane);
            if refused.is_some() || (!immediate && now >= deadline) {
                line.waiting.retain(|id| *id != caller);
                line.occupied[slot] = false;
                drop(state);
                self.wake();
                let timeout = if budget.is_some_and(|b| now >= b.deadline) {
                    Refusal::Expired
                } else {
                    Refusal::Timeout
                };
                return Err(refused.unwrap_or(timeout));
            }
            if line.waiting.front() == Some(&caller)
                && let Some(index) = self.idle(lane, line)
            {
                line.waiting.pop_front();
                line.active[index] = Some((caller, now));
                return Ok(Turn {
                    scheduler: self,
                    index,
                    ticket,
                    _local: std::marker::PhantomData,
                });
            }
            immediate = false;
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
        state.writer.queued() + state.reader.queued()
    }
}

impl Turn<'_> {
    pub(super) fn check(&self) -> Result<(), Refusal> {
        self.scheduler.check()
    }

    pub(super) fn quarantine(&self) {
        self.scheduler.state.lock().expect("database queue").sealed = Some(Refusal::Dirty);
        self.scheduler.wake();
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        let mut state = self.scheduler.state.lock().expect("database queue");
        let line = state.line(self.ticket.lane);
        line.active[self.index] = None;
        line.occupied[self.ticket.slot] = false;
        if thread::panicking() {
            state.sealed = Some(Refusal::Dirty);
        }
        drop(state);
        self.scheduler.wake();
    }
}

pub(super) struct Waiting {
    scheduler: Arc<Scheduler>,
    ticket: Ticket,
    since: Instant,
    result: Option<Result<(), Refusal>>,
}

impl Drop for Waiting {
    fn drop(&mut self) {
        let mut state = self.scheduler.state.lock().expect("database queue");
        state.line(self.ticket.lane).occupied[self.ticket.slot] = false;
        drop(state);
        if let Some(pool) = &self.scheduler.pool {
            let outcome = match self.result {
                Some(Ok(())) => Admission::Notified,
                Some(Err(reason)) => Admission::Refused(reason),
                None => Admission::Cancelled,
            };
            pool.metrics
                .admission(self.ticket.lane, self.since.elapsed(), outcome);
        }
    }
}

impl Waiting {
    pub(super) fn new(scheduler: Arc<Scheduler>, ticket: Ticket) -> Self {
        Self {
            scheduler,
            ticket,
            since: Instant::now(),
            result: None,
        }
    }

    fn ready(&self, state: &mut State, end: Instant) -> Result<bool, Refusal> {
        if let Some(reason) = self.scheduler.refusal(state) {
            return Err(reason);
        }
        if Instant::now() >= end {
            return Err(Refusal::Expired);
        }
        let line = state.line(self.ticket.lane);
        Ok(self.scheduler.idle(self.ticket.lane, line).is_some() && line.waiting.is_empty())
    }

    pub(super) fn wait(mut self, end: Instant, stop: &impl Fn() -> bool) -> Result<(), Refusal> {
        let result = loop {
            if stop() {
                break Err(Refusal::Closed);
            }
            let mut state = self.scheduler.state.lock().expect("database queue");
            match self.ready(&mut state, end) {
                Ok(false) => drop(
                    self.scheduler
                        .changed
                        .wait_timeout(state, retry::delay(end))
                        .expect("database queue"),
                ),
                ready => break ready.map(|_| ()),
            }
        };
        self.result = Some(result);
        result
    }

    pub(super) async fn wait_async(
        mut self,
        end: Instant,
        stop: &impl Fn() -> bool,
    ) -> Result<(), Refusal> {
        let result = loop {
            if stop() {
                break Err(Refusal::Closed);
            }
            let wake = self.scheduler.available.notified();
            let ready = self.ready(
                &mut self.scheduler.state.lock().expect("database queue"),
                end,
            );
            match ready {
                Ok(false) => {
                    let _ = tokio::time::timeout(retry::delay(end), wake).await;
                }
                ready => break ready.map(|_| ()),
            }
        };
        self.result = Some(result);
        result
    }
}
