//! Connections live in separate slots. Only a holder of the corresponding
//! admission ticket (or the final close worker) can touch a slot.

use std::io;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use nexcab_platform::paths::InstanceLock;
use rusqlite::{Connection, config::DbConfig};

use super::queue::{Admission, Lane, READERS};
use super::{Refusal, Scheduler, StorageError};
use crate::runtime::RuntimeFiles;
use crate::storage::{
    FileIdentity, open_reader, register_database_identity, volume::available_bytes,
};

pub(super) const SNAPSHOT_LIMIT: Duration = Duration::from_millis(250);
const CHECKPOINT_CHANGES: u64 = 256;
const CHECKPOINT_INTERVAL: Duration = Duration::from_millis(250);
const CHECKPOINT_BYTES: u64 = 4 << 20;
const WAL_WARNING: u64 = 32 << 20;
const FREE_WARNING: u64 = 128 << 20;
const WAL_LIMIT: u64 = 64 << 20;
const FREE_RESERVE: u64 = 64 << 20;

pub(super) type Slot = Mutex<Option<Connection>>;

pub(super) struct Pool {
    pub(super) readers: Vec<Slot>,
    pub(super) writer: Slot,
    pub(super) metrics: Metrics,
    directory: PathBuf,
    frame_size: u64,
    throttle: AtomicBool,
    // Drop the registration and instance lock after every connection,
    // including on partial startup or an unjoined shutdown thread.
    files: Mutex<Option<Arc<RuntimeFiles>>>,
}

impl Scheduler {
    pub(crate) fn for_files(
        lock: InstanceLock,
        writer: Connection,
        path: &Path,
        identity: &FileIdentity,
    ) -> Result<(Self, Arc<RuntimeFiles>), StorageError> {
        // A pooled writer can only checkpoint on close after the close worker
        // has collected every connection and verified the live file group.
        set_close_checkpoint_disabled(&writer, true)?;
        let registration = register_database_identity(path, *identity)?;
        let directory = path.parent().ok_or(Refusal::Dirty)?.to_owned();
        let files = Arc::new(RuntimeFiles {
            registration,
            _lock: lock,
        });
        let scheduler = Self::pooled(Pool {
            readers: Vec::with_capacity(READERS),
            writer: Mutex::new(Some(writer)),
            directory,
            frame_size: 0,
            throttle: AtomicBool::new(false),
            metrics: Metrics::default(),
            files: Mutex::new(Some(Arc::clone(&files))),
        });
        Ok((scheduler, files))
    }

    /// Complete the private pool only after the startup owner can hand a
    /// partially assembled pool to the same close worker as a live runtime.
    pub(crate) fn configure_pool(
        &mut self,
        path: &Path,
        identity: &FileIdentity,
    ) -> Result<(), StorageError> {
        let pool = self.pool.as_mut().ok_or(Refusal::Closed)?;
        let writer = pool
            .writer
            .get_mut()
            .map_err(|_| Refusal::Dirty)?
            .as_ref()
            .ok_or(Refusal::Closed)?;
        writer.busy_timeout(Duration::ZERO)?;
        writer.query_row("PRAGMA wal_autocheckpoint=0", [], |_| Ok(()))?;
        let page_size: u32 = writer.pragma_query_value(None, "page_size", |row| row.get(0))?;
        pool.frame_size = u64::from(page_size) + 24;
        for _ in 0..READERS {
            #[cfg(test)]
            if pool.readers.len() == 1 && crate::app::test_hooks::fault_enabled("second_reader") {
                return Err(io::Error::other("second reader unavailable").into());
            }
            let reader = open_reader(path, identity)?;
            pool.readers.push(Mutex::new(Some(reader)));
        }
        Ok(())
    }

    /// Run on the existing bounded close worker. Sealing is independent of
    /// SQLite I/O and never waits on these locks at the stop origin.
    pub(crate) fn finish(&self) -> Result<String, StorageError> {
        self.close();
        let pool = self.pool.as_ref().ok_or(Refusal::Closed)?;
        let started = Instant::now();
        let files = pool
            .files
            .lock()
            .expect("runtime files")
            .take()
            .ok_or(Refusal::Closed)?;
        let mut outcome = Ok(());
        let mut take = |slot: &Slot| {
            let mut guard = slot.lock().unwrap_or_else(|error| {
                outcome = Err(Refusal::Dirty.into());
                error.into_inner()
            });
            let connection = guard.take();
            if connection.is_none() {
                outcome = Err(Refusal::Dirty.into());
            }
            connection
        };
        let readers: Vec<_> = pool.readers.iter().filter_map(&mut take).collect();
        let writer = take(&pool.writer);
        if self.check() == Err(Refusal::Dirty) {
            outcome = Err(Refusal::Dirty.into());
        }
        let live = || {
            files.registration.live()?;
            files.registration.private()
        };
        // Recheck only after the in-flight SQLite work has settled. Keep the
        // still-protected writer open while closing the readers.
        outcome = outcome.and(live());
        for reader in readers {
            outcome = outcome.and(pool.close_connection(reader));
        }
        outcome = outcome.and(live());
        if let Some(writer) = writer {
            outcome = outcome.and_then(|()| set_close_checkpoint_disabled(&writer, false));
            outcome = outcome.and(pool.close_connection(writer));
        }
        outcome = outcome.and(files.registration.closed());
        pool.metrics.record(Phase::Close, started.elapsed());
        outcome?;
        Ok(pool.metrics.summary())
    }
}

fn set_close_checkpoint_disabled(writer: &Connection, disabled: bool) -> Result<(), StorageError> {
    if writer.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, disabled)? != disabled {
        return Err(Refusal::Dirty.into());
    }
    Ok(())
}

fn pressure(free: u64, backlog: u64) -> (bool, Option<Refusal>) {
    let deny = if free < FREE_RESERVE {
        Some(Refusal::Space)
    } else if backlog >= WAL_LIMIT {
        Some(Refusal::Backlog)
    } else {
        None
    };
    (free < FREE_WARNING || backlog >= WAL_WARNING, deny)
}

impl Pool {
    fn close_connection(&self, connection: Connection) -> Result<(), StorageError> {
        connection.close().map_err(|(_, error)| {
            self.metrics.sqlite(Phase::Close, &error);
            error.into()
        })
    }

    pub(super) fn live_wal_bytes(&self) -> Result<u64, StorageError> {
        // Never hold the shared lifetime lock across filesystem operations.
        let files = self
            .files
            .lock()
            .expect("runtime files")
            .clone()
            .ok_or(Refusal::Closed)?;
        files.registration.live()
    }

    pub(super) fn throttled(&self) -> bool {
        self.throttle.load(Ordering::Relaxed)
    }

    // Probe and checkpoint between transactions, before spending the caller's
    // remaining admission budget on BEGIN. PASSIVE may succeed only partially.
    pub(super) fn before_write(
        &self,
        writer: &Connection,
        scheduler: &Scheduler,
        bytes: u64,
    ) -> Result<(), StorageError> {
        self.probe_before_write(writer, scheduler, bytes, || {
            available_bytes(&self.directory)
        })
    }

    fn probe_before_write(
        &self,
        writer: &Connection,
        scheduler: &Scheduler,
        bytes: u64,
        mut available: impl FnMut() -> io::Result<u64>,
    ) -> Result<(), StorageError> {
        let free = available()?;
        let oldest = scheduler
            .oldest()
            .map_or(Duration::ZERO, |start| start.elapsed());
        let (due, mut denial) = {
            let mut stats = self.metrics.0.lock().expect("database metrics");
            if bytes == 0 {
                stats.lag = 0;
                stats.checked_bytes = 0;
            }
            // Apply known pressure before a checkpoint or later probe can fail.
            let denial = self.publish_pressure(&mut stats, free);
            stats.peak_wal = stats.peak_wal.max(bytes);
            stats.oldest = stats.oldest.max(oldest);
            let growth = bytes.saturating_sub(stats.checked_bytes);
            let changes = writer.total_changes().saturating_sub(stats.changes);
            let retry = stats
                .checkpoint
                .is_none_or(|when| when.elapsed() >= CHECKPOINT_INTERVAL);
            let due = changes >= CHECKPOINT_CHANGES
                || growth >= CHECKPOINT_BYTES
                || (retry && (stats.lag > 0 || free < FREE_WARNING || bytes >= CHECKPOINT_BYTES));
            (due, denial)
        };
        if due && bytes > 0 {
            scheduler.check()?;
            if let Some(budget) = super::current() {
                budget.check()?;
            }
            let start = Instant::now();
            let result = writer.query_row("PRAGMA main.wal_checkpoint(PASSIVE)", [], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, i64>(2)?,
                ))
            });
            self.metrics.record(Phase::Checkpoint, start.elapsed());
            let (busy, frames, copied) =
                result.inspect_err(|error| self.metrics.sqlite(Phase::Checkpoint, error))?;
            let sampled = available();
            let mut stats = self.metrics.0.lock().expect("database metrics");
            stats.checkpoint = Some(Instant::now());
            stats.checked_bytes = bytes;
            stats.changes = writer.total_changes();
            stats.frames = frames;
            stats.copied = copied;
            stats.peak_lag = stats.peak_lag.max(frames.saturating_sub(copied));
            // A reused WAL can be physically large with zero backlog. If
            // another checkpoint owns the lock, keep a conservative estimate
            // until the next successful sample.
            stats.lag = if busy != 0 || frames < 0 || copied < 0 {
                bytes
            } else {
                (frames.saturating_sub(copied).max(0) as u64).saturating_mul(self.frame_size)
            };
            denial = self.publish_pressure(&mut stats, sampled.as_ref().copied().unwrap_or(free));
            sampled?;
        }
        if let Some(reason) = denial {
            let mut stats = self.metrics.0.lock().expect("database metrics");
            stats.pressure[usize::from(reason == Refusal::Backlog)] += 1;
            return Err(reason.into());
        }
        Ok(())
    }

    fn publish_pressure(&self, stats: &mut Stats, free: u64) -> Option<Refusal> {
        stats.min_free = Some(stats.min_free.map_or(free, |old| old.min(free)));
        let (throttle, denial) = pressure(free, stats.lag);
        if self.throttle.swap(throttle, Ordering::Relaxed) != throttle && throttle {
            stats.warnings += 1;
        }
        denial
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Phase {
    ReadQueue,
    WriteQueue,
    Snapshot,
    Begin,
    Body,
    Commit,
    Rollback,
    Checkpoint,
    Close,
}

#[derive(Default)]
struct Timing {
    count: u64,
    total_us: u128,
    max_us: u128,
    buckets: [u64; 32],
}

impl Timing {
    // Upper bounds from a fixed-size histogram in microseconds.
    fn percentile(&self, percent: u64) -> u128 {
        let mut target = (self.count * percent).div_ceil(100);
        for (i, count) in self.buckets.iter().enumerate() {
            if target <= *count {
                return if i == 31 {
                    self.max_us
                } else {
                    (1_u128 << i).min(self.max_us)
                };
            }
            target -= count;
        }
        self.max_us
    }
}

impl std::fmt::Debug for Timing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "count={} total_us={} max_us={} p95_le_us={} p99_le_us={}",
            self.count,
            self.total_us,
            self.max_us,
            self.percentile(95),
            self.percentile(99)
        )
    }
}

#[derive(Debug, Default)]
struct Stats {
    timing: [Timing; Phase::Close as usize + 1],
    sqlite_errors: [SqliteErrors; Phase::Close as usize + 1],
    checkpoint: Option<Instant>,
    changes: u64,
    checked_bytes: u64,
    lag: u64,
    warnings: u64,
    frames: i64,
    copied: i64,
    peak_lag: i64,
    oldest: Duration,
    peak_wal: u64,
    min_free: Option<u64>,
    pressure: [u64; 2],
    admission: [QueueOutcomes; 2],
    interrupted_snapshots: u64,
    external: u64,
}

#[derive(Debug, Default)]
struct SqliteErrors {
    count: u64,
    last: Option<(i32, i32)>,
}

#[derive(Debug, Default)]
struct QueueOutcomes {
    acquired: u64,
    notified: u64,
    cancelled: u64,
    refused: [u64; Refusal::Timeout as usize + 1],
}

#[derive(Default)]
pub(super) struct Metrics(Mutex<Stats>);

impl Metrics {
    pub(super) fn record(&self, phase: Phase, elapsed: Duration) {
        self.0
            .lock()
            .expect("database metrics")
            .record(phase, elapsed);
    }

    pub(super) fn admission(&self, lane: Lane, elapsed: Duration, outcome: Admission) {
        let phase = match lane {
            Lane::Reader => Phase::ReadQueue,
            Lane::Writer => Phase::WriteQueue,
        };
        let mut stats = self.0.lock().expect("database metrics");
        stats.record(phase, elapsed);
        let outcomes = &mut stats.admission[phase as usize];
        match outcome {
            Admission::Acquired => outcomes.acquired += 1,
            Admission::Notified => outcomes.notified += 1,
            Admission::Cancelled => outcomes.cancelled += 1,
            Admission::Refused(reason) => outcomes.refused[reason as usize] += 1,
        }
    }

    pub(super) fn snapshot_interrupted(&self) {
        self.0
            .lock()
            .expect("database metrics")
            .interrupted_snapshots += 1;
    }

    pub(super) fn sqlite(&self, phase: Phase, error: &rusqlite::Error) {
        match error {
            rusqlite::Error::SqliteFailure(code, _)
            | rusqlite::Error::SqlInputError { error: code, .. } => {
                self.sqlite_code(phase, code.extended_code.get());
            }
            _ => {}
        }
    }

    pub(super) fn sqlite_code(&self, phase: Phase, extended: i32) {
        use rusqlite::ffi::{SQLITE_BUSY, SQLITE_DONE, SQLITE_LOCKED, SQLITE_OK, SQLITE_ROW};

        let primary = extended & 255;
        if matches!(primary, SQLITE_OK | SQLITE_ROW | SQLITE_DONE) {
            return;
        }
        let mut stats = self.0.lock().expect("database metrics");
        let errors = &mut stats.sqlite_errors[phase as usize];
        errors.count += 1;
        errors.last = Some((primary, extended));
        if matches!(primary, SQLITE_BUSY | SQLITE_LOCKED) {
            stats.external += 1;
        }
    }

    fn summary(&self) -> String {
        let stats = self.0.lock().expect("database metrics");
        format!(
            "sqlite: phases=read_queue,write_queue,snapshot,begin,body,commit,rollback,checkpoint,close last_error=primary,extended pressure=space,backlog admission=read,write refused=closed,dirty,reentrant,full,space,backlog,waiting,occupied,expired,timeout {stats:?}"
        )
    }
}

impl Stats {
    fn record(&mut self, phase: Phase, elapsed: Duration) {
        if matches!(phase, Phase::Snapshot) {
            self.oldest = self.oldest.max(elapsed);
        }
        let timing = &mut self.timing[phase as usize];
        let bucket = elapsed
            .as_micros()
            .max(1)
            .next_power_of_two()
            .ilog2()
            .min(31);
        timing.buckets[bucket as usize] += 1;
        timing.count += 1;
        timing.total_us += elapsed.as_micros();
        timing.max_us = timing.max_us.max(elapsed.as_micros());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::storage::scheduler::{
        Database, Role, current, queue::Request, retry, tests::start_runtime,
    };

    fn test_pool() -> Pool {
        Pool {
            readers: (0..READERS).map(|_| Mutex::new(None)).collect(),
            writer: Mutex::new(None),
            metrics: Metrics::default(),
            directory: PathBuf::new(),
            frame_size: 4096 + 24,
            throttle: AtomicBool::new(false),
            files: Mutex::new(None),
        }
    }

    #[test]
    fn pressure_uses_uncheckpointed_bytes_and_actual_free_space() {
        assert_eq!(pressure(FREE_WARNING, 0), (false, None));
        assert_eq!(pressure(FREE_WARNING - 1, 0), (true, None));
        assert_eq!(pressure(FREE_RESERVE, 0), (true, None));
        assert_eq!(pressure(FREE_RESERVE - 1, 0), (true, Some(Refusal::Space)));
        assert_eq!(pressure(u64::MAX, WAL_WARNING), (true, None));
        assert_eq!(
            pressure(u64::MAX, WAL_LIMIT),
            (true, Some(Refusal::Backlog))
        );
        assert_eq!(pressure(u64::MAX, 0), (false, None));
    }

    #[test]
    fn checkpoint_error_retains_known_space_pressure_until_recovery() {
        use rusqlite::ffi::SQLITE_AUTH;
        use rusqlite::hooks::{AuthContext, Authorization};

        let scheduler = Scheduler::pooled(test_pool());
        let pool = scheduler.pool.as_ref().unwrap();
        let mut writer = Connection::open_in_memory().unwrap();
        writer
            .authorizer(Some(|_: AuthContext<'_>| Authorization::Deny))
            .unwrap();
        assert!(
            pool.probe_before_write(&writer, &scheduler, CHECKPOINT_BYTES, || {
                Ok(FREE_WARNING - 1)
            })
            .is_err()
        );
        assert!(pool.throttled());
        assert_eq!(
            pool.metrics.0.lock().unwrap().sqlite_errors[Phase::Checkpoint as usize].last,
            Some((SQLITE_AUTH, SQLITE_AUTH))
        );
        writer
            .authorizer(None::<fn(AuthContext<'_>) -> Authorization>)
            .unwrap();
        pool.probe_before_write(&writer, &scheduler, CHECKPOINT_BYTES, || Ok(FREE_WARNING))
            .unwrap();
        assert!(!pool.throttled());
    }

    #[test]
    fn reports_snapshot_body_and_commit_codes_before_rollback() {
        use rusqlite::ffi::{
            SQLITE_CONSTRAINT, SQLITE_CONSTRAINT_FOREIGNKEY, SQLITE_CONSTRAINT_UNIQUE, SQLITE_ERROR,
        };

        let (_temp, mut runtime) = start_runtime();
        let scheduler = &runtime.scheduler;
        let metrics = &scheduler.pool.as_ref().unwrap().metrics;
        let rollbacks = metrics.0.lock().unwrap().timing[Phase::Rollback as usize].count;
        let reader = Database::attached(scheduler, Role::Health);
        let mut writer = Database::attached(scheduler, Role::Directory);

        let failed_read =
            reader
                .read()
                .unwrap()
                .query_row("SELECT abs(-9223372036854775808)", [], |_| Ok(()));
        assert_eq!(
            failed_read.unwrap_err().sqlite_extended_error_code(),
            Some(SQLITE_ERROR)
        );

        let failed_body = (|| -> rusqlite::Result<()> {
            let mut access = writer.write().unwrap();
            let tx = access.begin_immediate()?;
            tx.execute_batch("CREATE TABLE observed_body (n INTEGER UNIQUE)")?;
            tx.execute("INSERT INTO observed_body VALUES (1), (1)", [])?;
            tx.commit()
        })();
        assert_eq!(
            failed_body.unwrap_err().sqlite_extended_error_code(),
            Some(SQLITE_CONSTRAINT_UNIQUE)
        );

        let failed_commit = (|| -> rusqlite::Result<()> {
            let mut access = writer.write().unwrap();
            let tx = access.begin_immediate()?;
            tx.execute_batch(
                "CREATE TABLE observed_parent (n INTEGER PRIMARY KEY);
                 CREATE TABLE observed_child (n INTEGER REFERENCES observed_parent(n)
                                              DEFERRABLE INITIALLY DEFERRED);
                 INSERT INTO observed_child VALUES (1)",
            )?;
            tx.commit()
        })();
        assert_eq!(
            failed_commit.unwrap_err().sqlite_extended_error_code(),
            Some(SQLITE_CONSTRAINT_FOREIGNKEY)
        );
        writer
            .write()
            .unwrap()
            .begin_immediate()
            .unwrap()
            .commit()
            .unwrap();

        let stats = metrics.0.lock().unwrap();
        for (phase, primary, extended) in [
            (Phase::Snapshot, SQLITE_ERROR, SQLITE_ERROR),
            (Phase::Body, SQLITE_CONSTRAINT, SQLITE_CONSTRAINT_UNIQUE),
            (
                Phase::Commit,
                SQLITE_CONSTRAINT,
                SQLITE_CONSTRAINT_FOREIGNKEY,
            ),
        ] {
            let observed = &stats.sqlite_errors[phase as usize];
            assert!(observed.count > 0, "{phase:?}");
            assert_eq!(observed.last, Some((primary, extended)), "{phase:?}");
        }
        assert_eq!(stats.timing[Phase::Rollback as usize].count, rollbacks + 2);
        drop(stats);
        runtime.shutdown().unwrap();
    }

    #[tokio::test]
    async fn deferred_waits_report_drop_expiry_and_notification() {
        use crate::enrollment::EnrollmentError;
        use retry::{Failure, Limit};
        use std::sync::mpsc;
        use std::task::{Context, Waker};

        let bound = || Instant::now() + Duration::from_secs(3);
        let scheduler = Arc::new(Scheduler::pooled(test_pool()));
        let (held, ready) = mpsc::channel();
        let (release, done) = mpsc::channel();
        let owner = std::thread::spawn({
            let scheduler = Arc::clone(&scheduler);
            move || {
                let _turn = scheduler
                    .acquire(Lane::Writer, Request::Ordinary, None)
                    .unwrap();
                held.send(()).unwrap();
                done.recv_timeout(Duration::from_secs(5)).unwrap();
            }
        });
        ready.recv_timeout(Duration::from_secs(3)).unwrap();

        let attempt = |_| -> Result<(), EnrollmentError> {
            let _turn = scheduler
                .acquire(Lane::Writer, Request::Ordinary, current())
                .map_err(StorageError::from)?;
            Ok(())
        };
        let operation = |repeated| std::future::ready(attempt(repeated));
        let mut cancelled = Box::pin(retry::asynchronous(
            Limit::Until(bound()),
            || false,
            operation,
        ));
        assert!(
            cancelled
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(cancelled);

        let expired =
            retry::blocking(Limit::First(Instant::now()), || false, |_| {}, attempt).unwrap_err();
        assert_eq!(expired.refusal(), Some(Refusal::Expired));

        let mut notified = Box::pin(retry::asynchronous(
            Limit::Until(bound()),
            || false,
            operation,
        ));
        assert!(
            notified
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        release.send(()).unwrap();
        notified.await.unwrap();
        owner.join().unwrap();
        assert_eq!(scheduler.waiting(), 0);

        let stats = scheduler.pool.as_ref().unwrap().metrics.0.lock().unwrap();
        let outcomes = &stats.admission[Phase::WriteQueue as usize];
        assert_eq!(outcomes.acquired, 2);
        assert_eq!(outcomes.notified, 1);
        assert_eq!(outcomes.cancelled, 1);
        assert_eq!(outcomes.refused[Refusal::Expired as usize], 1);
        assert_eq!(stats.timing[Phase::WriteQueue as usize].count, 5);
    }
}
