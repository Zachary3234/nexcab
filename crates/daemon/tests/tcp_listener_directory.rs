//! Integration tests for directory-event-driven listener lifecycle.
//!
//! Real loopback sockets are bound and accepted through the listener module,
//! while the mapping layer is replaced by `FakeAllocator`, a deterministic
//! double that mirrors the mapping layer's allocation rules (pool order,
//! occupied-port skipping, conflict retention, unallocated bookkeeping,
//! bounded retry) and records every bind attempt. The gate and sink remain
//! test doubles so no production forwarding is wired.

use std::collections::{BTreeMap, BTreeSet};
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::time::Duration;

use nexcab_daemon::config::TcpPool;
use nexcab_daemon::tcp::listener::{
    AllocationError, AllocationOutcome, AllocationSource, BindFailure, BoundLoopback,
    ConnectionGate, ConnectionSink, DenyAllGate, DirectoryListeners, ListenerCounterSnapshot,
    MappingKey, RevokeOutcome, SnapshotOutcome, bind_loopback,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const IO_TIMEOUT: Duration = Duration::from_secs(2);
const SLOT_WIDTH: u16 = 16;
const FIRST_POOL_BASE: u16 = 21_000;
const LAST_POOL_BASE: u16 = 32_000;

static NEXT_POOL_BASE: AtomicU16 = AtomicU16::new(FIRST_POOL_BASE);

fn ipv6_loopback_supported() -> bool {
    match StdTcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)) {
        Ok(_) => true,
        Err(error) => !matches!(
            error.kind(),
            io::ErrorKind::Unsupported | io::ErrorKind::AddrNotAvailable
        ),
    }
}

/// Reserves a process-unique 16-port slot that is free on every supported
/// loopback family and returns the pool `[base, base + size - 1]` plus the
/// slot base for manual-port tests outside the pool.
fn free_pool(size: u16) -> (TcpPool, u16) {
    assert!(size <= 4, "pool must stay below the manual-port offset");
    let check_v6 = ipv6_loopback_supported();
    for _ in 0..200 {
        let base = NEXT_POOL_BASE.fetch_add(SLOT_WIDTH, Ordering::SeqCst);
        if base > LAST_POOL_BASE {
            NEXT_POOL_BASE.store(FIRST_POOL_BASE, Ordering::SeqCst);
            continue;
        }
        let mut held: Vec<StdTcpListener> = Vec::new();
        let mut free = true;
        'slot: for offset in 0..SLOT_WIDTH {
            let port = base + offset;
            match StdTcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)) {
                Ok(listener) => held.push(listener),
                Err(_) => {
                    free = false;
                    break 'slot;
                }
            }
            if check_v6 {
                match StdTcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)) {
                    Ok(listener) => held.push(listener),
                    Err(_) => {
                        free = false;
                        break 'slot;
                    }
                }
            }
        }
        drop(held);
        if free {
            return (
                TcpPool {
                    start: base,
                    end: base + size - 1,
                },
                base,
            );
        }
    }
    panic!("no free loopback port slot available");
}

fn occupy_v4(port: u16) -> StdTcpListener {
    StdTcpListener::bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port))
        .expect("occupy loopback port")
}

struct ToggleGate {
    online: AtomicBool,
}

impl ToggleGate {
    fn new(online: bool) -> Arc<Self> {
        Arc::new(Self {
            online: AtomicBool::new(online),
        })
    }

    fn set_online(&self, online: bool) {
        self.online.store(online, Ordering::SeqCst);
    }
}

impl ConnectionGate for ToggleGate {
    fn admit(&self, _key: &MappingKey) -> bool {
        self.online.load(Ordering::SeqCst)
    }
}

/// Test-double forwarding sink that echoes bytes back on the same stream.
struct EchoSink {
    admitted: AtomicUsize,
}

impl EchoSink {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            admitted: AtomicUsize::new(0),
        })
    }

    fn admitted(&self) -> usize {
        self.admitted.load(Ordering::SeqCst)
    }
}

impl ConnectionSink for EchoSink {
    fn accept(&self, _key: MappingKey, mut stream: TcpStream, _peer: SocketAddr) {
        self.admitted.fetch_add(1, Ordering::SeqCst);
        tokio::spawn(async move {
            let mut buffer = [0u8; 128];
            loop {
                match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => break,
                    Ok(count) => {
                        if stream.write_all(&buffer[..count]).await.is_err() {
                            break;
                        }
                    }
                }
            }
            let _ = stream.shutdown().await;
        });
    }
}

async fn echo_roundtrip(port: u16, payload: &[u8]) -> Vec<u8> {
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(("127.0.0.1", port)))
        .await
        .expect("connect timed out")
        .expect("connect must succeed");
    stream.write_all(payload).await.expect("write payload");
    let mut echoed = vec![0u8; payload.len()];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut echoed))
        .await
        .expect("echo timed out")
        .expect("echo read must succeed");
    echoed
}

async fn expect_closed_without_data(port: u16) {
    let mut stream = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(("127.0.0.1", port)))
        .await
        .expect("connect timed out")
        .expect("TCP handshake completes because the listener accepts the socket");
    let mut buffer = [0u8; 16];
    match tokio::time::timeout(IO_TIMEOUT, stream.read(&mut buffer))
        .await
        .expect("denied connection was not closed in time")
    {
        Ok(0) | Err(_) => {}
        Ok(count) => panic!("denied listener forwarded {count} bytes"),
    }
}

async fn wait_for_counter(
    listeners: &DirectoryListeners,
    expected: impl Fn(&ListenerCounterSnapshot) -> bool,
) {
    for _ in 0..200 {
        if expected(&listeners.registry().counters()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!(
        "counter condition not reached: {:?}",
        listeners.registry().counters()
    );
}

/// Deterministic allocation double mirroring the mapping layer's rules.
struct FakeAllocator {
    pool: TcpPool,
    records: BTreeMap<MappingKey, FakeRecord>,
    attempts: Vec<u16>,
    allocate_calls: Vec<MappingKey>,
    rebind_calls: Vec<MappingKey>,
    removed: Vec<MappingKey>,
    fail_allocate_once: BTreeSet<MappingKey>,
    fail_rebind_once: BTreeSet<MappingKey>,
    remove_failures_left: BTreeMap<MappingKey, usize>,
    retry_unallocated_calls: usize,
    retry_keys_calls: usize,
    last_retry_keys: Vec<MappingKey>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FakeRecord {
    Active(u16),
    Conflict(u16),
    Unallocated,
    Manual(u16),
}

impl FakeAllocator {
    fn new(pool: TcpPool) -> Self {
        Self {
            pool,
            records: BTreeMap::new(),
            attempts: Vec::new(),
            allocate_calls: Vec::new(),
            rebind_calls: Vec::new(),
            removed: Vec::new(),
            fail_allocate_once: BTreeSet::new(),
            fail_rebind_once: BTreeSet::new(),
            remove_failures_left: BTreeMap::new(),
            retry_unallocated_calls: 0,
            retry_keys_calls: 0,
            last_retry_keys: Vec::new(),
        }
    }

    fn seed_active(&mut self, key: &MappingKey, port: u16) {
        self.records.insert(key.clone(), FakeRecord::Active(port));
    }

    fn seed_conflict(&mut self, key: &MappingKey, port: u16) {
        self.records.insert(key.clone(), FakeRecord::Conflict(port));
    }

    fn seed_unallocated(&mut self, key: &MappingKey) {
        self.records.insert(key.clone(), FakeRecord::Unallocated);
    }

    fn seed_manual(&mut self, key: &MappingKey, port: u16) {
        self.records.insert(key.clone(), FakeRecord::Manual(port));
    }

    fn fail_next_allocate(&mut self, key: &MappingKey) {
        self.fail_allocate_once.insert(key.clone());
    }

    fn fail_next_rebind(&mut self, key: &MappingKey) {
        self.fail_rebind_once.insert(key.clone());
    }

    fn fail_remove_times(&mut self, key: &MappingKey, times: usize) {
        self.remove_failures_left.insert(key.clone(), times);
    }

    fn remove_attempts_for(&self, key: &MappingKey) -> usize {
        self.removed
            .iter()
            .filter(|attempted| *attempted == key)
            .count()
    }

    fn retry_calls(&self) -> usize {
        self.retry_unallocated_calls
    }

    fn record(&self, key: &MappingKey) -> Option<FakeRecord> {
        self.records.get(key).copied()
    }

    fn attempts(&self) -> &[u16] {
        &self.attempts
    }

    fn attempts_for(&self, port: u16) -> usize {
        self.attempts
            .iter()
            .filter(|attempted| **attempted == port)
            .count()
    }

    fn occupied_ports(&self) -> BTreeSet<u16> {
        self.records
            .values()
            .filter_map(|record| match record {
                FakeRecord::Active(port)
                | FakeRecord::Conflict(port)
                | FakeRecord::Manual(port) => Some(*port),
                FakeRecord::Unallocated => None,
            })
            .collect()
    }

    fn try_bind(&mut self, port: u16) -> Result<BoundLoopback, BindFailure> {
        self.attempts.push(port);
        bind_loopback(port)
    }

    fn allocate_from_pool(&mut self) -> Option<(u16, BoundLoopback)> {
        let occupied = self.occupied_ports();
        for port in self.pool.start..=self.pool.end {
            if occupied.contains(&port) {
                // Ports occupied by mapping rows are skipped without a bind
                // attempt, matching the mapping layer's candidate set.
                continue;
            }
            if let Ok(handle) = self.try_bind(port) {
                return Some((port, handle));
            }
        }
        None
    }

    fn bind_existing_record(
        &mut self,
        key: &MappingKey,
    ) -> Result<AllocationOutcome, AllocationError> {
        let Some(record) = self.records.get(key).copied() else {
            return Ok(AllocationOutcome::Unbound);
        };
        match record {
            FakeRecord::Active(port) | FakeRecord::Conflict(port) | FakeRecord::Manual(port) => {
                match self.try_bind(port) {
                    Ok(handle) => {
                        let next = match record {
                            FakeRecord::Manual(_) => FakeRecord::Manual(port),
                            _ => FakeRecord::Active(port),
                        };
                        self.records.insert(key.clone(), next);
                        Ok(AllocationOutcome::Bound { handle })
                    }
                    Err(_) => {
                        self.records.insert(key.clone(), FakeRecord::Conflict(port));
                        Ok(AllocationOutcome::Unbound)
                    }
                }
            }
            FakeRecord::Unallocated => match self.allocate_from_pool() {
                Some((port, handle)) => {
                    self.records.insert(key.clone(), FakeRecord::Active(port));
                    Ok(AllocationOutcome::Bound { handle })
                }
                None => Ok(AllocationOutcome::Unbound),
            },
        }
    }
}

impl AllocationSource for FakeAllocator {
    fn allocate(&mut self, key: &MappingKey) -> Result<AllocationOutcome, AllocationError> {
        self.allocate_calls.push(key.clone());
        if self.fail_allocate_once.remove(key) {
            return Err(AllocationError::new("injected mapping write failure"));
        }
        if self.records.contains_key(key) {
            return Ok(AllocationOutcome::Unchanged);
        }
        match self.allocate_from_pool() {
            Some((port, handle)) => {
                self.records.insert(key.clone(), FakeRecord::Active(port));
                Ok(AllocationOutcome::Bound { handle })
            }
            None => {
                self.records.insert(key.clone(), FakeRecord::Unallocated);
                Ok(AllocationOutcome::Unbound)
            }
        }
    }

    fn rebind(&mut self, key: &MappingKey) -> Result<AllocationOutcome, AllocationError> {
        self.rebind_calls.push(key.clone());
        if self.fail_rebind_once.remove(key) {
            return Err(AllocationError::new("injected mapping write failure"));
        }
        self.bind_existing_record(key)
    }

    fn restore_all(&mut self) -> Result<Vec<(MappingKey, AllocationOutcome)>, AllocationError> {
        let keys: Vec<MappingKey> = self.records.keys().cloned().collect();
        let mut rows = Vec::with_capacity(keys.len());
        for key in keys {
            let outcome = self.rebind(&key)?;
            rows.push((key, outcome));
        }
        Ok(rows)
    }

    fn retry_unallocated(
        &mut self,
    ) -> Result<Vec<(MappingKey, AllocationOutcome)>, AllocationError> {
        self.retry_unallocated_calls += 1;
        let unallocated: Vec<MappingKey> = self
            .records
            .iter()
            .filter(|(_, record)| matches!(record, FakeRecord::Unallocated))
            .map(|(key, _)| key.clone())
            .collect();
        let mut rows = Vec::with_capacity(unallocated.len());
        for key in unallocated {
            let outcome = match self.allocate_from_pool() {
                Some((port, handle)) => {
                    self.records.insert(key.clone(), FakeRecord::Active(port));
                    AllocationOutcome::Bound { handle }
                }
                None => AllocationOutcome::Unbound,
            };
            rows.push((key, outcome));
        }
        Ok(rows)
    }

    fn retry_keys(
        &mut self,
        keys: &[MappingKey],
    ) -> Result<Vec<(MappingKey, AllocationOutcome)>, AllocationError> {
        self.retry_keys_calls += 1;
        self.last_retry_keys = keys.to_vec();
        let mut rows = Vec::with_capacity(keys.len());
        for key in keys {
            let record = match self.records.get(key) {
                Some(record) => *record,
                None => continue,
            };
            if !matches!(record, FakeRecord::Unallocated) {
                continue;
            }
            let outcome = match self.allocate_from_pool() {
                Some((port, handle)) => {
                    self.records.insert(key.clone(), FakeRecord::Active(port));
                    AllocationOutcome::Bound { handle }
                }
                None => AllocationOutcome::Unbound,
            };
            rows.push((key.clone(), outcome));
        }
        Ok(rows)
    }

    fn remove_mapping(&mut self, key: &MappingKey) -> Result<bool, AllocationError> {
        self.removed.push(key.clone());
        if let Some(left) = self.remove_failures_left.get_mut(key)
            && *left > 0
        {
            *left -= 1;
            return Err(AllocationError::new("injected mapping delete failure"));
        }
        Ok(self.records.remove(key).is_some())
    }

    fn reserved_port(&self, key: &MappingKey) -> Result<Option<u16>, AllocationError> {
        Ok(match self.records.get(key) {
            Some(
                FakeRecord::Active(port) | FakeRecord::Conflict(port) | FakeRecord::Manual(port),
            ) => Some(*port),
            Some(FakeRecord::Unallocated) | None => None,
        })
    }
}

fn key(node: &str, entry: &str) -> MappingKey {
    MappingKey::new(node, entry)
}

#[tokio::test]
async fn startup_restore_installs_active_rows_without_rebinding_conflict_or_unallocated() {
    let (pool, base) = free_pool(3);
    let (p0, p1, p2) = (base, base + 1, base + 2);
    let key_a = key("node-a", "active-one");
    let key_b = key("node-a", "conflict-one");
    let key_c = key("node-a", "unallocated-one");
    let key_d = key("node-b", "active-two");

    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_active(&key_a, p0);
    alloc.seed_conflict(&key_b, p1);
    alloc.seed_unallocated(&key_c);
    alloc.seed_active(&key_d, p2);
    let blocker = occupy_v4(p1);

    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let outcome = listeners
        .restore(&mut alloc)
        .await
        .expect("startup restore");
    assert_eq!(
        outcome.installed,
        vec![(key_a.clone(), p0), (key_d.clone(), p2)]
    );
    assert_eq!(outcome.unbound, vec![key_b.clone(), key_c.clone()]);
    assert!(outcome.failed.is_empty());

    // One bind attempt per persisted port, in key order; no duplicates.
    assert_eq!(alloc.attempts(), &[p0, p1, p2]);
    assert_eq!(alloc.attempts_for(p0), 1);
    assert_eq!(alloc.attempts_for(p1), 1);
    assert_eq!(alloc.attempts_for(p2), 1);

    assert_eq!(listeners.known_port(&key_a), Some(Some(p0)));
    assert_eq!(listeners.known_port(&key_b), Some(None));
    assert_eq!(listeners.known_port(&key_c), Some(None));
    assert_eq!(listeners.known_port(&key_d), Some(Some(p2)));
    assert_eq!(listeners.registry().active_port(&key_a), Some(p0));
    assert_eq!(listeners.registry().active_port(&key_b), None);
    assert_eq!(listeners.registry().active_port(&key_c), None);
    assert_eq!(listeners.registry().active_port(&key_d), Some(p2));
    assert_eq!(listeners.registry().active().len(), 2);
    assert_eq!(alloc.record(&key_b), Some(FakeRecord::Conflict(p1)));
    assert_eq!(alloc.record(&key_c), Some(FakeRecord::Unallocated));

    assert_eq!(echo_roundtrip(p0, b"a-restored").await, b"a-restored");
    assert_eq!(echo_roundtrip(p2, b"d-restored").await, b"d-restored");

    // Release the blocker and run a snapshot re-sync: only the conflict row
    // retries its historical port; active listeners stay untouched and the
    // unallocated row gets one bounded pass that finds no free candidate.
    drop(blocker);
    let desired = vec![key_a.clone(), key_b.clone(), key_c.clone(), key_d.clone()];
    let snapshot = listeners.apply_snapshot(&desired, &mut alloc).await;
    assert!(snapshot.removed.is_empty());
    assert!(snapshot.allocated.is_empty());
    assert_eq!(snapshot.rebound, vec![(key_b.clone(), p1)]);
    assert!(snapshot.retried.is_empty());
    assert!(snapshot.failed.is_empty());
    assert_eq!(alloc.attempts_for(p0), 1);
    assert_eq!(alloc.attempts_for(p1), 2);
    assert_eq!(alloc.attempts_for(p2), 1);
    assert_eq!(listeners.registry().active_port(&key_b), Some(p1));
    assert_eq!(listeners.known_port(&key_c), Some(None));
    assert_eq!(echo_roundtrip(p1, b"b-rebound").await, b"b-rebound");

    let closed = listeners.shutdown().await;
    assert_eq!(closed, 3);
}

#[tokio::test]
async fn repeated_snapshots_do_not_reallocate_rebind_or_reset_connections() {
    let (pool, base) = free_pool(2);
    let (p0, p1) = (base, base + 1);
    let key_a = key("node-a", "alpha");
    let key_b = key("node-a", "beta");
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let desired = vec![key_a.clone(), key_b.clone()];
    let first = listeners.apply_snapshot(&desired, &mut alloc).await;
    assert_eq!(
        first.allocated,
        vec![(key_a.clone(), p0), (key_b.clone(), p1)]
    );
    assert_eq!(alloc.attempts(), &[p0, p1]);
    assert_eq!(alloc.allocate_calls.len(), 2);

    // Keep one connection open across the repeated snapshots: a rebuilt
    // listener would reset it.
    let mut persistent = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(("127.0.0.1", p0)))
        .await
        .expect("connect timed out")
        .expect("connect");
    persistent.write_all(b"first").await.expect("write first");
    let mut buffer = [0u8; 5];
    tokio::time::timeout(IO_TIMEOUT, persistent.read_exact(&mut buffer))
        .await
        .expect("read timed out")
        .expect("read first");
    assert_eq!(&buffer, b"first");

    for variant in [
        desired.clone(),
        vec![key_a.clone(), key_b.clone(), key_a.clone()],
        vec![key_b.clone(), key_a.clone()],
    ] {
        let repeat = listeners.apply_snapshot(&variant, &mut alloc).await;
        assert_eq!(
            repeat,
            Default::default(),
            "repeated snapshot must be a no-op"
        );
    }
    assert_eq!(alloc.attempts(), &[p0, p1], "no duplicate binds on repeats");
    assert_eq!(alloc.allocate_calls.len(), 2, "no reallocation on repeats");
    assert!(alloc.rebind_calls.is_empty(), "no rebind on active keys");
    assert_eq!(listeners.registry().active_port(&key_a), Some(p0));
    assert_eq!(listeners.registry().active_port(&key_b), Some(p1));

    persistent.write_all(b"still").await.expect("write still");
    let mut buffer = [0u8; 5];
    tokio::time::timeout(IO_TIMEOUT, persistent.read_exact(&mut buffer))
        .await
        .expect("read timed out")
        .expect("read still");
    assert_eq!(&buffer, b"still");

    assert_eq!(listeners.shutdown().await, 2);
}

#[tokio::test]
async fn offline_and_reconnect_keep_the_listener_and_refuse_until_online() {
    let (pool, base) = free_pool(1);
    let p0 = base;
    let key_a = key("node-a", "webui-tcp");
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate.clone());
    listeners.registry().attach_sink(sink.clone());

    let desired = vec![key_a.clone()];
    let first = listeners.apply_snapshot(&desired, &mut alloc).await;
    assert_eq!(first.allocated, vec![(key_a.clone(), p0)]);
    assert_eq!(alloc.attempts(), &[p0]);
    assert_eq!(echo_roundtrip(p0, b"online").await, b"online");
    assert_eq!(sink.admitted(), 1);

    // Session loss: the listener and port stay, new connections are closed
    // before any handoff.
    gate.set_online(false);
    expect_closed_without_data(p0).await;
    wait_for_counter(&listeners, |counters| counters.rejected == 1).await;
    assert_eq!(sink.admitted(), 1, "offline path must not reach the sink");
    assert_eq!(listeners.registry().active_port(&key_a), Some(p0));
    assert_eq!(listeners.known_port(&key_a), Some(Some(p0)));

    // Reconnect sync while offline: no reallocation, no rebind, no new bind.
    let reconnect = listeners.apply_snapshot(&desired, &mut alloc).await;
    assert_eq!(reconnect, Default::default());
    assert_eq!(alloc.attempts(), &[p0]);
    assert_eq!(listeners.registry().active_port(&key_a), Some(p0));

    // Ready session after reconnect: same listener accepts again.
    gate.set_online(true);
    assert_eq!(echo_roundtrip(p0, b"reconnected").await, b"reconnected");
    assert_eq!(sink.admitted(), 2);
    assert_eq!(alloc.attempts(), &[p0]);

    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn entry_removal_closes_listener_releases_port_and_readd_allocates_fresh() {
    let (pool, base) = free_pool(2);
    let (p0, p1) = (base, base + 1);
    let key_a = key("node-a", "alpha");
    let key_b = key("node-b", "beta");
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(
        first.allocated,
        vec![(key_a.clone(), p0), (key_b.clone(), p1)]
    );
    assert_eq!(alloc.attempts(), &[p0, p1]);

    // Entry A removed from the shared directory (or changed type / unshared).
    let removed = listeners
        .apply_snapshot(std::slice::from_ref(&key_b), &mut alloc)
        .await;
    assert_eq!(removed.removed, vec![key_a.clone()]);
    assert!(removed.retried.is_empty());
    assert!(removed.failed.is_empty());
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(listeners.registry().active_port(&key_b), Some(p1));
    assert_eq!(alloc.record(&key_a), None);
    assert_eq!(alloc.removed, vec![key_a.clone()]);
    assert_eq!(alloc.attempts(), &[p0, p1], "removal itself binds nothing");
    assert!(
        TcpStream::connect(("127.0.0.1", p0)).await.is_err(),
        "removed listener must refuse connections"
    );
    // The port is released before apply_snapshot returns.
    let reclaimed = bind_loopback(p0).expect("released port must bind immediately");
    reclaimed.release();
    assert_eq!(echo_roundtrip(p1, b"b-still").await, b"b-still");

    // Repeating the same snapshot is a no-op.
    let repeat = listeners
        .apply_snapshot(std::slice::from_ref(&key_b), &mut alloc)
        .await;
    assert_eq!(repeat, Default::default());
    assert_eq!(alloc.attempts(), &[p0, p1]);

    // Re-adding A is a fresh allocation and reinstalls on a free port.
    let readded = listeners
        .apply_snapshot(&[key_b.clone(), key_a.clone()], &mut alloc)
        .await;
    assert_eq!(readded.allocated, vec![(key_a.clone(), p0)]);
    assert_eq!(alloc.attempts_for(p0), 2);
    assert_eq!(alloc.attempts_for(p1), 1);
    assert_eq!(listeners.registry().active_port(&key_a), Some(p0));
    assert_eq!(echo_roundtrip(p0, b"a-fresh").await, b"a-fresh");

    assert_eq!(listeners.shutdown().await, 2);
}

#[tokio::test]
async fn grant_revocation_releases_all_source_listeners_and_regrant_reallocates() {
    let (pool, base) = free_pool(3);
    let (p0, p1, p2) = (base, base + 1, base + 2);
    let a1 = key("node-a", "svc1");
    let a2 = key("node-a", "svc2");
    let b1 = key("node-b", "svc1");
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let all = vec![a1.clone(), a2.clone(), b1.clone()];
    let first = listeners.apply_snapshot(&all, &mut alloc).await;
    assert_eq!(
        first.allocated,
        vec![(a1.clone(), p0), (a2.clone(), p1), (b1.clone(), p2)]
    );
    assert_eq!(alloc.attempts(), &[p0, p1, p2]);

    let revoked = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(revoked.released, vec![a1.clone(), a2.clone()]);
    assert!(revoked.retried.is_empty());
    assert!(revoked.discarded.is_empty());
    assert!(revoked.failed.is_empty());
    assert_eq!(listeners.registry().active_port(&a1), None);
    assert_eq!(listeners.registry().active_port(&a2), None);
    assert_eq!(listeners.registry().active_port(&b1), Some(p2));
    assert_eq!(alloc.removed, vec![a1.clone(), a2.clone()]);
    assert_eq!(alloc.record(&b1), Some(FakeRecord::Active(p2)));
    assert_eq!(alloc.attempts(), &[p0, p1, p2], "revocation binds nothing");
    for port in [p0, p1] {
        let reclaimed = bind_loopback(port).expect("revoked port must be released");
        reclaimed.release();
    }
    assert_eq!(echo_roundtrip(p2, b"b1-untouched").await, b"b1-untouched");

    // A second revocation for the same peer is idempotent.
    let second = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(second, Default::default());
    assert_eq!(listeners.registry().active_port(&b1), Some(p2));

    // Re-authorization: fresh auto allocation for the same keys.
    let regranted = listeners.apply_snapshot(&all, &mut alloc).await;
    assert_eq!(
        regranted.allocated,
        vec![(a1.clone(), p0), (a2.clone(), p1)]
    );
    assert_eq!(alloc.attempts_for(p0), 2);
    assert_eq!(alloc.attempts_for(p1), 2);
    assert_eq!(
        alloc.attempts_for(p2),
        1,
        "unaffected sibling must not rebind"
    );
    assert_eq!(echo_roundtrip(p0, b"a1-regranted").await, b"a1-regranted");
    assert_eq!(echo_roundtrip(p1, b"a2-regranted").await, b"a2-regranted");

    assert_eq!(listeners.shutdown().await, 3);
}

#[tokio::test]
async fn revocation_does_not_retain_manual_port_or_mode() {
    let (pool, base) = free_pool(1);
    let p_pool = base;
    let p_manual = base + 8;
    let key_a = key("node-a", "manual-svc");
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_manual(&key_a, p_manual);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    // Existing manual record: allocate leaves it unchanged with zero binds,
    // then one snapshot-sync rebind materializes the listener on its port.
    let first = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert!(first.allocated.is_empty());
    assert_eq!(first.rebound, vec![(key_a.clone(), p_manual)]);
    assert_eq!(alloc.attempts(), &[p_manual]);
    assert_eq!(listeners.registry().active_port(&key_a), Some(p_manual));
    assert_eq!(echo_roundtrip(p_manual, b"manual").await, b"manual");

    let revoked = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(revoked.released, vec![key_a.clone()]);
    assert_eq!(alloc.record(&key_a), None, "manual record is deleted");
    let reclaimed = bind_loopback(p_manual).expect("manual port must be released");
    reclaimed.release();

    // Re-granted: auto allocation from the current pool, never the old manual
    // port.
    let regranted = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(regranted.allocated, vec![(key_a.clone(), p_pool)]);
    assert_eq!(alloc.attempts(), &[p_manual, p_pool]);
    assert_eq!(listeners.registry().active_port(&key_a), Some(p_pool));
    assert_eq!(echo_roundtrip(p_pool, b"auto").await, b"auto");
    assert!(
        TcpStream::connect(("127.0.0.1", p_manual)).await.is_err(),
        "old manual port must not be re-opened after re-authorization"
    );

    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn allocation_failure_is_isolated_and_retried_on_the_next_snapshot() {
    let (pool, base) = free_pool(2);
    let (p0, p1) = (base, base + 1);
    let key_a = key("node-a", "alpha");
    let key_b = key("node-b", "beta");
    let mut alloc = FakeAllocator::new(pool);
    alloc.fail_next_allocate(&key_a);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let desired = vec![key_a.clone(), key_b.clone()];
    let first = listeners.apply_snapshot(&desired, &mut alloc).await;
    assert_eq!(first.failed.len(), 1);
    assert_eq!(first.failed[0].0, key_a);
    assert_eq!(first.allocated, vec![(key_b.clone(), p0)]);
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(
        listeners.known_port(&key_a),
        None,
        "failed key stays retryable"
    );
    assert_eq!(alloc.record(&key_a), None);
    assert_eq!(alloc.attempts(), &[p0], "failed allocation binds nothing");
    assert_eq!(echo_roundtrip(p0, b"b-first").await, b"b-first");

    // The next snapshot retries only the failed key; B stays untouched.
    let second = listeners.apply_snapshot(&desired, &mut alloc).await;
    assert!(second.failed.is_empty());
    assert_eq!(second.allocated, vec![(key_a.clone(), p1)]);
    assert_eq!(alloc.attempts(), &[p0, p1]);
    assert_eq!(listeners.registry().active_port(&key_a), Some(p1));
    assert_eq!(listeners.registry().active_port(&key_b), Some(p0));
    assert_eq!(echo_roundtrip(p1, b"a-retried").await, b"a-retried");

    assert_eq!(listeners.shutdown().await, 2);
}

#[tokio::test]
async fn pool_exhaustion_leaves_no_listener_and_release_triggers_one_bounded_retry() {
    let (pool, base) = free_pool(2);
    let (p0, p1) = (base, base + 1);
    let key_a = key("node-a", "alpha");
    let key_b = key("node-a", "beta");
    let key_c = key("node-b", "gamma");
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone(), key_c.clone()], &mut alloc)
        .await;
    assert_eq!(
        first.allocated,
        vec![(key_a.clone(), p0), (key_b.clone(), p1)]
    );
    assert_eq!(first.unbound, vec![key_c.clone()]);
    assert_eq!(
        alloc.attempts(),
        &[p0, p1],
        "occupied candidates are skipped without bind attempts"
    );
    assert_eq!(alloc.record(&key_c), Some(FakeRecord::Unallocated));
    assert_eq!(listeners.known_port(&key_c), Some(None));
    assert_eq!(listeners.registry().active_port(&key_c), None);
    assert!(TcpStream::connect(("127.0.0.1", p0)).await.is_ok());
    // C has no listener at all; the only ports in use are A and B.
    assert_eq!(listeners.registry().active().len(), 2);

    // Removing A releases p0 and triggers the bounded retry pass: C takes the
    // freed port, B is untouched.
    let second = listeners
        .apply_snapshot(&[key_b.clone(), key_c.clone()], &mut alloc)
        .await;
    assert_eq!(second.removed, vec![key_a.clone()]);
    assert_eq!(second.retried, vec![(key_c.clone(), p0)]);
    assert!(second.failed.is_empty());
    assert_eq!(alloc.attempts(), &[p0, p1, p0]);
    assert_eq!(listeners.registry().active_port(&key_c), Some(p0));
    assert_eq!(listeners.registry().active_port(&key_b), Some(p1));
    assert_eq!(echo_roundtrip(p0, b"c-retried").await, b"c-retried");
    assert_eq!(echo_roundtrip(p1, b"b-kept").await, b"b-kept");

    // Repeating the snapshot does not trigger another retry or bind.
    let repeat = listeners
        .apply_snapshot(&[key_b.clone(), key_c.clone()], &mut alloc)
        .await;
    assert_eq!(repeat, Default::default());
    assert_eq!(alloc.attempts(), &[p0, p1, p0]);

    assert_eq!(listeners.shutdown().await, 2);
}

#[tokio::test]
async fn stray_retry_handle_is_released_without_installing_a_listener() {
    let (pool, base) = free_pool(2);
    let p0 = base;
    let key_a = key("node-a", "alpha");
    let stray = key("node-z", "stray-row");
    let mut alloc = FakeAllocator::new(pool);
    // A persisted unallocated row that is not part of the desired set.
    alloc.seed_unallocated(&stray);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(first.allocated, vec![(key_a.clone(), p0)]);
    assert_eq!(echo_roundtrip(p0, b"alpha").await, b"alpha");

    // Removing A triggers the retry pass; the stray row is bound by the double
    // but the coordinator must release the handle instead of installing it.
    let removed = listeners.apply_snapshot(&[], &mut alloc).await;
    assert_eq!(removed.removed, vec![key_a.clone()]);
    assert!(removed.retried.is_empty());
    assert_eq!(removed.discarded, vec![stray.clone()]);
    assert_eq!(listeners.registry().active_port(&stray), None);
    assert!(listeners.registry().active().is_empty());

    // The discarded handle was closed before returning: the port is free.
    let reclaimed = bind_loopback(p0).expect("discarded handle must close its port");
    reclaimed.release();

    assert_eq!(listeners.shutdown().await, 0);
}

#[tokio::test]
async fn directory_driven_listeners_are_closed_by_default_without_gate_or_sink() {
    let (pool, base) = free_pool(1);
    let p0 = base;
    let key_a = key("node-a", "webui-tcp");
    let mut alloc = FakeAllocator::new(pool);

    // Default deny gate: TCP handshake completes at the listener, then the
    // connection is closed without reading or forwarding a byte.
    let mut listeners = DirectoryListeners::new(Arc::new(DenyAllGate));
    let first = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(first.allocated, vec![(key_a.clone(), p0)]);
    expect_closed_without_data(p0).await;
    wait_for_counter(&listeners, |counters| counters.rejected == 1).await;
    let counters = listeners.registry().counters();
    assert_eq!(counters.accepted, 1);
    assert_eq!(counters.rejected, 1);
    assert_eq!(counters.admitted, 0);
    assert_eq!(counters.unhandled, 0);
    assert_eq!(listeners.shutdown().await, 1);

    // An admitting gate without any sink attached is equally closed.
    let (pool, base) = free_pool(1);
    let p1 = base;
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let mut listeners = DirectoryListeners::new(gate);
    let first = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(first.allocated, vec![(key_a.clone(), p1)]);
    expect_closed_without_data(p1).await;
    wait_for_counter(&listeners, |counters| counters.unhandled == 1).await;
    let counters = listeners.registry().counters();
    assert_eq!(counters.accepted, 1);
    assert_eq!(counters.unhandled, 1);
    assert_eq!(counters.admitted, 0);
    assert_eq!(counters.rejected, 0);
    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn rebind_failure_is_isolated_and_retried_on_the_next_snapshot() {
    let (pool, base) = free_pool(1);
    let p0 = base;
    let key_a = key("node-a", "conflict-rebind");
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_active(&key_a, p0);
    let blocker = occupy_v4(p0);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    // Startup restore cannot bind the persisted port while it is occupied.
    let restored = listeners.restore(&mut alloc).await.expect("restore");
    assert!(restored.installed.is_empty());
    assert_eq!(restored.unbound, vec![key_a.clone()]);
    assert_eq!(alloc.attempts(), &[p0]);
    assert_eq!(listeners.known_port(&key_a), Some(None));
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Conflict(p0)));

    // The port is freed, but the mapping write for the rebind fails: the key
    // keeps its historical port, no listener is installed and nothing binds.
    drop(blocker);
    alloc.fail_next_rebind(&key_a);
    let failed = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(failed.failed.len(), 1);
    assert_eq!(failed.failed[0].0, key_a);
    assert!(failed.rebound.is_empty());
    assert_eq!(alloc.attempts(), &[p0]);
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(listeners.known_port(&key_a), Some(None));
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Conflict(p0)));

    // The next snapshot retries the same historical port and succeeds.
    let retried = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert!(retried.failed.is_empty());
    assert_eq!(retried.rebound, vec![(key_a.clone(), p0)]);
    assert_eq!(alloc.attempts(), &[p0, p0]);
    assert_eq!(listeners.registry().active_port(&key_a), Some(p0));
    assert_eq!(echo_roundtrip(p0, b"same-port").await, b"same-port");

    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn revocation_delete_failures_keep_pending_cleanup_until_repeat_succeeds() {
    let (pool, base) = free_pool(1);
    let p_pool = base;
    let p_manual = base + 8;
    let key_a = key("node-a", "manual-svc");
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_manual(&key_a, p_manual);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(first.rebound, vec![(key_a.clone(), p_manual)]);
    assert_eq!(listeners.registry().active_port(&key_a), Some(p_manual));

    // Two consecutive delete failures: each revocation event retries once.
    alloc.fail_remove_times(&key_a, 2);
    let revoked = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(revoked.released, vec![key_a.clone()]);
    assert_eq!(revoked.failed.len(), 1);
    assert_eq!(revoked.failed[0].0, key_a);
    assert!(revoked.cleaned.is_empty());
    assert_eq!(revoked.pending_cleanup, vec![key_a.clone()]);
    assert_eq!(listeners.pending_cleanup(), vec![key_a.clone()]);
    assert_eq!(
        alloc.record(&key_a),
        Some(FakeRecord::Manual(p_manual)),
        "stale row must remain until deletion succeeds"
    );
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(listeners.known_port(&key_a), None);
    let reclaimed = bind_loopback(p_manual)
        .expect("listener close must release the port even when delete fails");
    reclaimed.release();
    assert_eq!(alloc.attempts(), &[p_manual], "cleanup never binds a port");

    let second = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(second.failed.len(), 1);
    assert_eq!(second.failed[0].0, key_a);
    assert!(second.cleaned.is_empty());
    assert_eq!(second.pending_cleanup, vec![key_a.clone()]);
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Manual(p_manual)));
    assert_eq!(alloc.attempts(), &[p_manual]);
    assert_eq!(listeners.registry().active_port(&key_a), None);

    let third = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(third.cleaned, vec![key_a.clone()]);
    assert!(third.failed.is_empty());
    assert!(third.pending_cleanup.is_empty());
    assert_eq!(listeners.pending_cleanup(), Vec::new());
    assert_eq!(alloc.record(&key_a), None);
    assert_eq!(alloc.attempts(), &[p_manual]);
    assert_eq!(alloc.remove_attempts_for(&key_a), 3);

    // Re-authorization after successful cleanup allocates fresh from the pool
    // and never restores the stale manual port.
    let regranted = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(regranted.allocated, vec![(key_a.clone(), p_pool)]);
    assert!(regranted.rebound.is_empty());
    assert_eq!(alloc.attempts(), &[p_manual, p_pool]);
    assert_eq!(listeners.registry().active_port(&key_a), Some(p_pool));
    assert_eq!(
        echo_roundtrip(p_pool, b"auto-after-cleanup").await,
        b"auto-after-cleanup"
    );
    assert!(
        TcpStream::connect(("127.0.0.1", p_manual)).await.is_err(),
        "stale manual port must not be reopened after cleanup"
    );

    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn immediate_regrant_after_delete_failure_waits_for_cleanup_then_allocates_auto() {
    let (pool, base) = free_pool(1);
    let p_pool = base;
    let p_manual = base + 8;
    let key_a = key("node-a", "manual-svc");
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_manual(&key_a, p_manual);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(first.rebound, vec![(key_a.clone(), p_manual)]);

    alloc.fail_remove_times(&key_a, 2);
    let revoked = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(revoked.pending_cleanup, vec![key_a.clone()]);
    assert_eq!(revoked.failed.len(), 1);

    // Immediate re-authorization while the delete still fails: the stale row
    // must not be rebound to the old manual port and no listener comes up.
    let blocked = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert!(blocked.allocated.is_empty());
    assert!(blocked.rebound.is_empty());
    assert!(blocked.cleaned.is_empty());
    assert_eq!(blocked.failed.len(), 1);
    assert_eq!(blocked.failed[0].0, key_a);
    assert_eq!(blocked.pending_cleanup, vec![key_a.clone()]);
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(listeners.known_port(&key_a), None);
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Manual(p_manual)));
    assert_eq!(
        alloc.attempts(),
        &[p_manual],
        "no stale rebind while pending"
    );
    assert!(
        TcpStream::connect(("127.0.0.1", p_manual)).await.is_err(),
        "stale manual port must stay closed while cleanup is pending"
    );

    // Next event: cleanup succeeds first and the same event allocates fresh.
    let regranted = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(regranted.cleaned, vec![key_a.clone()]);
    assert!(regranted.failed.is_empty());
    assert!(regranted.pending_cleanup.is_empty());
    assert_eq!(regranted.allocated, vec![(key_a.clone(), p_pool)]);
    assert!(regranted.rebound.is_empty());
    assert_eq!(alloc.attempts(), &[p_manual, p_pool]);
    assert_eq!(listeners.registry().active_port(&key_a), Some(p_pool));
    assert_eq!(echo_roundtrip(p_pool, b"fresh-pool").await, b"fresh-pool");
    assert!(TcpStream::connect(("127.0.0.1", p_manual)).await.is_err());

    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn snapshot_removal_delete_failure_retries_cleanup_and_readds_fresh() {
    let (pool, base) = free_pool(2);
    let (p0, p1) = (base, base + 1);
    let key_a = key("node-a", "alpha");
    let key_b = key("node-b", "beta");
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(
        first.allocated,
        vec![(key_a.clone(), p0), (key_b.clone(), p1)]
    );

    alloc.fail_remove_times(&key_a, 1);
    let removed = listeners
        .apply_snapshot(std::slice::from_ref(&key_b), &mut alloc)
        .await;
    assert_eq!(removed.removed, vec![key_a.clone()]);
    assert_eq!(removed.failed.len(), 1);
    assert_eq!(removed.failed[0].0, key_a);
    assert!(removed.cleaned.is_empty());
    assert_eq!(removed.pending_cleanup, vec![key_a.clone()]);
    assert_eq!(listeners.pending_cleanup(), vec![key_a.clone()]);
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Active(p0)));
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(listeners.registry().active_port(&key_b), Some(p1));
    let reclaimed =
        bind_loopback(p0).expect("listener close releases the port even when delete fails");
    reclaimed.release();
    assert_eq!(
        alloc.attempts(),
        &[p0, p1],
        "removal and cleanup bind nothing"
    );
    assert_eq!(echo_roundtrip(p1, b"b-kept").await, b"b-kept");

    // Next snapshot retries the pending deletion without touching live keys.
    let retried = listeners
        .apply_snapshot(std::slice::from_ref(&key_b), &mut alloc)
        .await;
    assert_eq!(retried.cleaned, vec![key_a.clone()]);
    assert!(retried.failed.is_empty());
    assert!(retried.removed.is_empty());
    assert!(retried.pending_cleanup.is_empty());
    assert_eq!(alloc.record(&key_a), None);
    assert_eq!(listeners.registry().active_port(&key_b), Some(p1));
    assert_eq!(alloc.attempts(), &[p0, p1]);

    // Re-adding A is a fresh allocation on a free port, not a stale rebind.
    let readded = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(readded.allocated, vec![(key_a.clone(), p0)]);
    assert!(readded.rebound.is_empty());
    assert_eq!(alloc.attempts(), &[p0, p1, p0]);
    assert_eq!(echo_roundtrip(p0, b"a-fresh").await, b"a-fresh");

    assert_eq!(listeners.shutdown().await, 2);
}

#[tokio::test]
async fn pending_cleanup_failure_is_isolated_across_sources() {
    let (pool, base) = free_pool(3);
    let (p0, p1, p2) = (base, base + 1, base + 2);
    let key_a = key("node-a", "svc");
    let key_b = key("node-b", "svc");
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(
        first.allocated,
        vec![(key_a.clone(), p0), (key_b.clone(), p1)]
    );

    // Source A's delete keeps failing across two events.
    alloc.fail_remove_times(&key_a, 2);
    let revoked_a = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(revoked_a.released, vec![key_a.clone()]);
    assert_eq!(revoked_a.failed.len(), 1);
    assert_eq!(revoked_a.pending_cleanup, vec![key_a.clone()]);
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Active(p0)));
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(listeners.registry().active_port(&key_b), Some(p1));

    // Revoking source B must complete for B even though A's cleanup fails
    // again in the same event.
    let revoked_b = listeners.revoke_source("node-b", &mut alloc).await;
    assert_eq!(revoked_b.released, vec![key_b.clone()]);
    assert_eq!(revoked_b.failed.len(), 1);
    assert_eq!(
        revoked_b.failed[0].0, key_a,
        "only source A's cleanup fails"
    );
    assert!(revoked_b.cleaned.is_empty());
    assert_eq!(revoked_b.pending_cleanup, vec![key_a.clone()]);
    assert_eq!(alloc.record(&key_b), None);
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Active(p0)));
    assert_eq!(listeners.registry().active_port(&key_b), None);
    assert!(listeners.registry().active().is_empty());
    let reclaimed = bind_loopback(p1).expect("source B port must be released independently");
    reclaimed.release();
    assert_eq!(alloc.attempts(), &[p0, p1], "cleanup failures bind nothing");

    // Source B can be re-granted on its own even while A's cleanup is pending.
    let regrant_b = listeners
        .apply_snapshot(std::slice::from_ref(&key_b), &mut alloc)
        .await;
    assert_eq!(regrant_b.cleaned, vec![key_a.clone()]);
    assert!(regrant_b.failed.is_empty());
    assert!(regrant_b.pending_cleanup.is_empty());
    assert_eq!(regrant_b.allocated, vec![(key_b.clone(), p0)]);
    assert_eq!(alloc.record(&key_a), None);
    assert_eq!(echo_roundtrip(p0, b"b-regranted").await, b"b-regranted");
    let _ = p2;
    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn late_handle_for_pending_cleanup_key_is_released_without_listener() {
    let (pool, base) = free_pool(2);
    let (p0, p1) = (base, base + 1);
    let key_a = key("node-a", "a");
    let key_b = key("node-b", "b");
    let key_c = key("node-c", "c");
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone(), key_c.clone()], &mut alloc)
        .await;
    assert_eq!(
        first.allocated,
        vec![(key_a.clone(), p0), (key_b.clone(), p1)]
    );
    assert_eq!(first.unbound, vec![key_c.clone()]);
    assert_eq!(alloc.record(&key_c), Some(FakeRecord::Unallocated));

    // C has no listener but its unallocated row remains after two delete
    // failures across the revoke and the next event.
    alloc.fail_remove_times(&key_c, 2);
    let revoked_c = listeners.revoke_source("node-c", &mut alloc).await;
    assert_eq!(revoked_c.released, vec![key_c.clone()]);
    assert_eq!(revoked_c.failed.len(), 1);
    assert_eq!(revoked_c.pending_cleanup, vec![key_c.clone()]);
    assert_eq!(alloc.record(&key_c), Some(FakeRecord::Unallocated));

    // The next snapshot removes A, freeing p0; the release-triggered retry
    // binds the stale pending row C, but its late handle must be discarded.
    let second = listeners
        .apply_snapshot(std::slice::from_ref(&key_b), &mut alloc)
        .await;
    assert_eq!(second.removed, vec![key_a.clone()]);
    assert!(second.cleaned.is_empty());
    assert_eq!(second.failed.len(), 1);
    assert_eq!(second.failed[0].0, key_c);
    assert!(second.retried.is_empty());
    assert_eq!(second.discarded, vec![key_c.clone()]);
    assert_eq!(second.pending_cleanup, vec![key_c.clone()]);
    assert_eq!(listeners.registry().active_port(&key_c), None);
    assert_eq!(listeners.registry().active_port(&key_b), Some(p1));
    assert_eq!(listeners.registry().active().len(), 1);
    assert_eq!(
        alloc.attempts(),
        &[p0, p1, p0],
        "stale row bound once, then discarded"
    );
    let reclaimed = bind_loopback(p0).expect("discarded late handle must close its port");
    reclaimed.release();
    assert_eq!(alloc.record(&key_c), Some(FakeRecord::Active(p0)));

    // The next event finally cleans the stale row; no listener appears for C.
    let third = listeners
        .apply_snapshot(std::slice::from_ref(&key_b), &mut alloc)
        .await;
    assert_eq!(third.cleaned, vec![key_c.clone()]);
    assert!(third.failed.is_empty());
    assert!(third.pending_cleanup.is_empty());
    assert_eq!(alloc.record(&key_c), None);
    assert_eq!(listeners.registry().active_port(&key_c), None);
    assert_eq!(alloc.attempts(), &[p0, p1, p0]);

    assert_eq!(listeners.shutdown().await, 1);
}

/// Polls `future` exactly once, asserts it is pending at its first await point
/// and then drops it, simulating task cancellation at that await.
async fn cancel_at_first_pending<F: Future>(future: F) {
    let mut future = Box::pin(future);
    std::future::poll_fn(|cx| {
        assert!(
            future.as_mut().poll(cx).is_pending(),
            "future must be pending on its first poll"
        );
        std::task::Poll::Ready(())
    })
    .await;
}

#[tokio::test]
async fn cancelled_revoke_is_completed_by_repeat_revoke_then_regrants_auto() {
    let (pool, base) = free_pool(1);
    let p_pool = base;
    let p_manual = base + 8;
    let key_a = key("node-a", "manual-svc");
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_manual(&key_a, p_manual);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(first.rebound, vec![(key_a.clone(), p_manual)]);

    cancel_at_first_pending(listeners.revoke_source("node-a", &mut alloc)).await;

    // Cleanup responsibility was recorded before the cancelled await.
    assert_eq!(listeners.pending_cleanup(), vec![key_a.clone()]);
    assert_eq!(listeners.known_port(&key_a), None);
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Manual(p_manual)));
    assert_eq!(alloc.remove_attempts_for(&key_a), 0);
    assert_eq!(alloc.attempts(), &[p_manual]);

    // The repeated revocation waits for the listener stop, deletes the stale
    // row and releases the old port.
    let repeat = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(repeat.cleaned, vec![key_a.clone()]);
    assert!(repeat.failed.is_empty());
    assert!(repeat.pending_cleanup.is_empty());
    assert_eq!(listeners.pending_cleanup(), Vec::new());
    assert_eq!(alloc.record(&key_a), None);
    assert_eq!(alloc.remove_attempts_for(&key_a), 1);
    assert_eq!(alloc.attempts(), &[p_manual], "cleanup never binds");
    let reclaimed = bind_loopback(p_manual).expect("repeat revoke must release the port");
    reclaimed.release();

    // Re-grant allocates fresh from the pool, never the stale manual port.
    let regranted = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(regranted.allocated, vec![(key_a.clone(), p_pool)]);
    assert!(regranted.rebound.is_empty());
    assert_eq!(alloc.attempts(), &[p_manual, p_pool]);
    assert_eq!(listeners.registry().active_port(&key_a), Some(p_pool));
    assert_eq!(echo_roundtrip(p_pool, b"auto").await, b"auto");
    assert!(TcpStream::connect(("127.0.0.1", p_manual)).await.is_err());
    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn cancelled_revoke_then_immediate_regrant_waits_for_stop_and_cleanup() {
    let (pool, base) = free_pool(1);
    let p_pool = base;
    let p_manual = base + 8;
    let key_a = key("node-a", "manual-svc");
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_manual(&key_a, p_manual);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(first.rebound, vec![(key_a.clone(), p_manual)]);
    cancel_at_first_pending(listeners.revoke_source("node-a", &mut alloc)).await;
    assert_eq!(listeners.pending_cleanup(), vec![key_a.clone()]);

    // Immediate re-authorization without a repeated revoke: the same event
    // waits for the stop, deletes the stale row and only then allocates.
    let regranted = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(regranted.cleaned, vec![key_a.clone()]);
    assert!(regranted.failed.is_empty());
    assert!(regranted.pending_cleanup.is_empty());
    assert_eq!(regranted.allocated, vec![(key_a.clone(), p_pool)]);
    assert!(regranted.rebound.is_empty());
    assert_eq!(alloc.attempts(), &[p_manual, p_pool]);
    assert_eq!(alloc.remove_attempts_for(&key_a), 1);
    assert_eq!(listeners.registry().active_port(&key_a), Some(p_pool));
    assert_eq!(echo_roundtrip(p_pool, b"fresh-auto").await, b"fresh-auto");
    assert!(TcpStream::connect(("127.0.0.1", p_manual)).await.is_err());
    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn cancelled_snapshot_removal_is_completed_by_repeat_event_and_readds_fresh() {
    let (pool, base) = free_pool(2);
    let (p0, p1) = (base, base + 1);
    let p_manual = base + 8;
    let key_a = key("node-a", "manual-svc");
    let key_b = key("node-b", "beta");
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_manual(&key_a, p_manual);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(first.rebound, vec![(key_a.clone(), p_manual)]);
    assert_eq!(first.allocated, vec![(key_b.clone(), p0)]);
    assert_eq!(alloc.attempts(), &[p0, p_manual]);

    cancel_at_first_pending(listeners.apply_snapshot(std::slice::from_ref(&key_b), &mut alloc))
        .await;
    assert_eq!(listeners.pending_cleanup(), vec![key_a.clone()]);
    assert_eq!(listeners.known_port(&key_a), None);
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Manual(p_manual)));
    assert_eq!(alloc.remove_attempts_for(&key_a), 0);
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(listeners.registry().active_port(&key_b), Some(p0));

    // The repeated snapshot finishes the stop and cleanup, sibling untouched.
    let retried = listeners
        .apply_snapshot(std::slice::from_ref(&key_b), &mut alloc)
        .await;
    assert_eq!(retried.cleaned, vec![key_a.clone()]);
    assert!(retried.failed.is_empty());
    assert!(retried.pending_cleanup.is_empty());
    assert_eq!(alloc.record(&key_a), None);
    assert_eq!(alloc.remove_attempts_for(&key_a), 1);
    assert_eq!(alloc.attempts(), &[p0, p_manual], "repeat binds nothing");
    let reclaimed = bind_loopback(p_manual).expect("repeat snapshot must release the old port");
    reclaimed.release();
    assert_eq!(echo_roundtrip(p0, b"b-kept").await, b"b-kept");

    // Re-adding A is a fresh auto allocation, not a stale manual rebind.
    let readded = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(readded.allocated, vec![(key_a.clone(), p1)]);
    assert!(readded.rebound.is_empty());
    assert_eq!(alloc.attempts(), &[p0, p_manual, p1]);
    assert_eq!(echo_roundtrip(p1, b"a-fresh").await, b"a-fresh");
    assert!(TcpStream::connect(("127.0.0.1", p_manual)).await.is_err());
    assert_eq!(listeners.shutdown().await, 2);
}

#[tokio::test]
async fn cancelled_revoke_then_immediate_regrant_blocked_while_delete_still_fails() {
    let (pool, base) = free_pool(1);
    let p_pool = base;
    let p_manual = base + 8;
    let key_a = key("node-a", "manual-svc");
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_manual(&key_a, p_manual);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(first.rebound, vec![(key_a.clone(), p_manual)]);
    alloc.fail_remove_times(&key_a, 1);
    cancel_at_first_pending(listeners.revoke_source("node-a", &mut alloc)).await;
    assert_eq!(listeners.pending_cleanup(), vec![key_a.clone()]);
    assert_eq!(alloc.remove_attempts_for(&key_a), 0);

    // Immediate re-authorization while the delete still fails: cleanup keeps
    // the responsibility and the stale manual port stays closed.
    let blocked = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert!(blocked.cleaned.is_empty());
    assert_eq!(blocked.failed.len(), 1);
    assert_eq!(blocked.failed[0].0, key_a);
    assert_eq!(blocked.pending_cleanup, vec![key_a.clone()]);
    assert!(blocked.allocated.is_empty());
    assert!(blocked.rebound.is_empty());
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(listeners.known_port(&key_a), None);
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Manual(p_manual)));
    assert_eq!(alloc.remove_attempts_for(&key_a), 1);
    assert_eq!(alloc.attempts(), &[p_manual]);
    assert!(TcpStream::connect(("127.0.0.1", p_manual)).await.is_err());

    // The next snapshot completes cleanup and allocates fresh auto.
    let regranted = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(regranted.cleaned, vec![key_a.clone()]);
    assert!(regranted.failed.is_empty());
    assert!(regranted.pending_cleanup.is_empty());
    assert_eq!(regranted.allocated, vec![(key_a.clone(), p_pool)]);
    assert_eq!(alloc.attempts(), &[p_manual, p_pool]);
    assert_eq!(listeners.registry().active_port(&key_a), Some(p_pool));
    assert_eq!(
        echo_roundtrip(p_pool, b"auto-after-cleanup").await,
        b"auto-after-cleanup"
    );
    assert!(TcpStream::connect(("127.0.0.1", p_manual)).await.is_err());
    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn cancelled_revoke_delete_refailures_isolate_sibling_and_regrant() {
    let (pool, base) = free_pool(2);
    let p0 = base;
    let p_manual = base + 8;
    let key_a = key("node-a", "manual-svc");
    let key_b = key("node-b", "beta");
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_manual(&key_a, p_manual);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(first.rebound, vec![(key_a.clone(), p_manual)]);
    assert_eq!(first.allocated, vec![(key_b.clone(), p0)]);
    assert_eq!(alloc.attempts(), &[p0, p_manual]);

    alloc.fail_remove_times(&key_a, 2);
    cancel_at_first_pending(listeners.revoke_source("node-a", &mut alloc)).await;
    assert_eq!(listeners.pending_cleanup(), vec![key_a.clone()]);
    assert_eq!(alloc.remove_attempts_for(&key_a), 0);

    // Repeated revoke waits for the stop and retries the delete, which fails
    // again; the stale manual port is released but the row stays.
    let repeat = listeners.revoke_source("node-a", &mut alloc).await;
    assert!(repeat.cleaned.is_empty());
    assert_eq!(repeat.failed.len(), 1);
    assert_eq!(repeat.failed[0].0, key_a);
    assert_eq!(repeat.pending_cleanup, vec![key_a.clone()]);
    assert_eq!(alloc.remove_attempts_for(&key_a), 1);
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Manual(p_manual)));
    let reclaimed = bind_loopback(p_manual).expect("stop must be awaited even when delete fails");
    reclaimed.release();
    assert_eq!(listeners.registry().active_port(&key_a), None);

    // Revoking the sibling source completes for B while A's cleanup fails
    // again in the same event.
    let sibling = listeners.revoke_source("node-b", &mut alloc).await;
    assert_eq!(sibling.released, vec![key_b.clone()]);
    assert_eq!(sibling.failed.len(), 1);
    assert_eq!(sibling.failed[0].0, key_a);
    assert!(sibling.cleaned.is_empty());
    assert_eq!(sibling.pending_cleanup, vec![key_a.clone()]);
    assert_eq!(alloc.record(&key_b), None);
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Manual(p_manual)));
    assert_eq!(alloc.remove_attempts_for(&key_a), 2);
    assert!(listeners.registry().active().is_empty());
    let reclaimed_b = bind_loopback(p0).expect("sibling port must be released independently");
    reclaimed_b.release();
    assert_eq!(
        alloc.attempts(),
        &[p0, p_manual],
        "cleanup failures bind nothing"
    );

    // Immediate re-grant for A: cleanup succeeds first, then fresh auto.
    let regranted = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(regranted.cleaned, vec![key_a.clone()]);
    assert!(regranted.failed.is_empty());
    assert!(regranted.pending_cleanup.is_empty());
    assert_eq!(regranted.allocated, vec![(key_a.clone(), p0)]);
    assert_eq!(alloc.attempts(), &[p0, p_manual, p0]);
    assert_eq!(listeners.registry().active_port(&key_a), Some(p0));
    assert_eq!(echo_roundtrip(p0, b"a-fresh").await, b"a-fresh");
    assert!(TcpStream::connect(("127.0.0.1", p_manual)).await.is_err());
    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn cancelled_pending_cleanup_retry_keeps_responsibility_until_completed() {
    let (pool, base) = free_pool(1);
    let p_pool = base;
    let p_manual = base + 8;
    let key_a = key("node-a", "manual-svc");
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_manual(&key_a, p_manual);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(first.rebound, vec![(key_a.clone(), p_manual)]);
    cancel_at_first_pending(listeners.revoke_source("node-a", &mut alloc)).await;
    assert_eq!(listeners.pending_cleanup(), vec![key_a.clone()]);

    // Cancelling the re-entry at its cleanup stop wait keeps the pending
    // responsibility and never resolves the key to the stale manual row.
    cancel_at_first_pending(listeners.apply_snapshot(std::slice::from_ref(&key_a), &mut alloc))
        .await;
    assert_eq!(listeners.pending_cleanup(), vec![key_a.clone()]);
    assert_eq!(listeners.known_port(&key_a), None);
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Manual(p_manual)));
    assert_eq!(alloc.remove_attempts_for(&key_a), 0);
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(alloc.attempts(), &[p_manual]);

    // The completing event cleans the row and allocates fresh auto.
    let regranted = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(regranted.cleaned, vec![key_a.clone()]);
    assert!(regranted.failed.is_empty());
    assert!(regranted.pending_cleanup.is_empty());
    assert_eq!(regranted.allocated, vec![(key_a.clone(), p_pool)]);
    assert_eq!(alloc.attempts(), &[p_manual, p_pool]);
    assert_eq!(listeners.registry().active_port(&key_a), Some(p_pool));
    assert_eq!(echo_roundtrip(p_pool, b"auto").await, b"auto");
    assert!(TcpStream::connect(("127.0.0.1", p_manual)).await.is_err());
    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn cancelled_revoke_same_source_two_keys_registers_whole_batch_and_regrants_auto() {
    let (pool, base) = free_pool(2);
    let (p0, p1) = (base, base + 1);
    let p_manual = base + 8;
    let keys = [key("node-a", "a"), key("node-a", "b")];
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_manual(&keys[1], p_manual);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners.apply_snapshot(&keys, &mut alloc).await;
    assert_eq!(first.allocated, vec![(keys[0].clone(), p0)]);
    assert_eq!(first.rebound, vec![(keys[1].clone(), p_manual)]);
    assert_eq!(alloc.attempts(), &[p0, p_manual]);

    cancel_at_first_pending(listeners.revoke_source("node-a", &mut alloc)).await;

    // At suspension the whole batch is registered as pending cleanup and every
    // listener stop is already initiated; no key stays known or listening.
    assert_eq!(listeners.pending_cleanup(), keys.to_vec());
    assert_eq!(listeners.known_port(&keys[0]), None);
    assert_eq!(listeners.known_port(&keys[1]), None);
    assert!(listeners.registry().active().is_empty());
    assert_eq!(alloc.record(&keys[0]), Some(FakeRecord::Active(p0)));
    assert_eq!(alloc.record(&keys[1]), Some(FakeRecord::Manual(p_manual)));
    assert_eq!(alloc.remove_attempts_for(&keys[0]), 0);
    assert_eq!(alloc.remove_attempts_for(&keys[1]), 0);
    assert_eq!(alloc.attempts(), &[p0, p_manual]);

    // Immediate re-grant of both keys: cleanup waits both stops, deletes both
    // stale rows and only then allocates fresh auto ports.
    let regranted = listeners.apply_snapshot(&keys, &mut alloc).await;
    assert_eq!(regranted.cleaned, keys.to_vec());
    assert!(regranted.failed.is_empty());
    assert!(regranted.pending_cleanup.is_empty());
    assert_eq!(
        regranted.allocated,
        vec![(keys[0].clone(), p0), (keys[1].clone(), p1)]
    );
    assert!(regranted.rebound.is_empty());
    assert_eq!(alloc.attempts(), &[p0, p_manual, p0, p1]);
    assert_eq!(alloc.record(&keys[1]), Some(FakeRecord::Active(p1)));
    assert_eq!(echo_roundtrip(p0, b"a-auto").await, b"a-auto");
    assert_eq!(echo_roundtrip(p1, b"b-auto").await, b"b-auto");
    assert!(TcpStream::connect(("127.0.0.1", p_manual)).await.is_err());
    assert_eq!(listeners.shutdown().await, 2);
}

#[tokio::test]
async fn cancelled_empty_snapshot_two_keys_registers_whole_batch_and_regrants_auto() {
    let (pool, base) = free_pool(2);
    let (p0, p1) = (base, base + 1);
    let p_manual = base + 8;
    let keys = [key("node-a", "a"), key("node-a", "b")];
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_manual(&keys[1], p_manual);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners.apply_snapshot(&keys, &mut alloc).await;
    assert_eq!(first.allocated, vec![(keys[0].clone(), p0)]);
    assert_eq!(first.rebound, vec![(keys[1].clone(), p_manual)]);

    cancel_at_first_pending(listeners.apply_snapshot(&[], &mut alloc)).await;

    assert_eq!(listeners.pending_cleanup(), keys.to_vec());
    assert_eq!(listeners.known_port(&keys[0]), None);
    assert_eq!(listeners.known_port(&keys[1]), None);
    assert!(listeners.registry().active().is_empty());
    assert_eq!(alloc.record(&keys[0]), Some(FakeRecord::Active(p0)));
    assert_eq!(alloc.record(&keys[1]), Some(FakeRecord::Manual(p_manual)));
    assert_eq!(alloc.remove_attempts_for(&keys[0]), 0);
    assert_eq!(alloc.remove_attempts_for(&keys[1]), 0);

    let regranted = listeners.apply_snapshot(&keys, &mut alloc).await;
    assert_eq!(regranted.cleaned, keys.to_vec());
    assert!(regranted.failed.is_empty());
    assert!(regranted.pending_cleanup.is_empty());
    assert_eq!(
        regranted.allocated,
        vec![(keys[0].clone(), p0), (keys[1].clone(), p1)]
    );
    assert!(regranted.rebound.is_empty());
    assert_eq!(alloc.attempts(), &[p0, p_manual, p0, p1]);
    assert_eq!(echo_roundtrip(p0, b"a-auto").await, b"a-auto");
    assert_eq!(echo_roundtrip(p1, b"b-auto").await, b"b-auto");
    assert!(TcpStream::connect(("127.0.0.1", p_manual)).await.is_err());
    assert_eq!(listeners.shutdown().await, 2);
}

#[tokio::test]
async fn old_pending_retry_suspension_keeps_new_batch_responsibility() {
    let (pool, base) = free_pool(3);
    let (p0, p1) = (base, base + 1);
    let p_manual = base + 8;
    let key_p = key("node-p", "p");
    let key_a = key("node-a", "a");
    let key_b = key("node-a", "b");
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_manual(&key_b, p_manual);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(&[key_p.clone(), key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(
        first.allocated,
        vec![(key_p.clone(), p0), (key_a.clone(), p1)]
    );
    assert_eq!(first.rebound, vec![(key_b.clone(), p_manual)]);

    // First cancellation leaves node-p pending cleanup.
    cancel_at_first_pending(listeners.revoke_source("node-p", &mut alloc)).await;
    assert_eq!(listeners.pending_cleanup(), vec![key_p.clone()]);

    // Second event revokes node-a while node-p's cleanup retry is the await
    // that suspends first; the new batch must still be registered and its
    // stops initiated before that await.
    cancel_at_first_pending(listeners.revoke_source("node-a", &mut alloc)).await;
    let mut expected_pending = vec![key_p.clone(), key_a.clone(), key_b.clone()];
    expected_pending.sort();
    assert_eq!(listeners.pending_cleanup(), expected_pending);
    assert_eq!(listeners.known_port(&key_a), None);
    assert_eq!(listeners.known_port(&key_b), None);
    assert!(listeners.registry().active().is_empty());
    assert_eq!(alloc.record(&key_p), Some(FakeRecord::Active(p0)));
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Active(p1)));
    assert_eq!(alloc.record(&key_b), Some(FakeRecord::Manual(p_manual)));
    assert_eq!(alloc.remove_attempts_for(&key_a), 0);
    assert_eq!(alloc.remove_attempts_for(&key_b), 0);
    assert_eq!(alloc.attempts(), &[p0, p1, p_manual]);

    // Restoring node-a's keys finishes every pending cleanup first, then
    // allocates fresh auto ports; node-p stays gone.
    let regranted = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(regranted.cleaned, expected_pending);
    assert!(regranted.failed.is_empty());
    assert!(regranted.pending_cleanup.is_empty());
    assert_eq!(
        regranted.allocated,
        vec![(key_a.clone(), p0), (key_b.clone(), p1)]
    );
    assert!(regranted.rebound.is_empty());
    assert_eq!(alloc.attempts(), &[p0, p1, p_manual, p0, p1]);
    assert_eq!(listeners.registry().active_port(&key_p), None);
    assert_eq!(echo_roundtrip(p0, b"a-auto").await, b"a-auto");
    assert_eq!(echo_roundtrip(p1, b"b-auto").await, b"b-auto");
    assert!(TcpStream::connect(("127.0.0.1", p_manual)).await.is_err());
    assert_eq!(listeners.shutdown().await, 2);
}

#[tokio::test]
async fn cancelled_batch_with_delete_refailures_keeps_pending_and_regrants_per_key() {
    let (pool, base) = free_pool(2);
    let (p0, p1) = (base, base + 1);
    let p_manual = base + 8;
    let keys = [key("node-a", "a"), key("node-a", "b")];
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_manual(&keys[1], p_manual);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners.apply_snapshot(&keys, &mut alloc).await;
    assert_eq!(first.allocated, vec![(keys[0].clone(), p0)]);
    assert_eq!(first.rebound, vec![(keys[1].clone(), p_manual)]);

    // The cancellation registers and stops both keys; the next event's delete
    // for key a fails twice, so a stays pending while b is cleaned and
    // reallocated fresh.
    alloc.fail_remove_times(&keys[0], 2);
    cancel_at_first_pending(listeners.revoke_source("node-a", &mut alloc)).await;
    let first_regrant = listeners.apply_snapshot(&keys, &mut alloc).await;
    assert_eq!(first_regrant.cleaned, vec![keys[1].clone()]);
    assert_eq!(first_regrant.failed.len(), 1);
    assert_eq!(first_regrant.failed[0].0, keys[0]);
    assert_eq!(first_regrant.pending_cleanup, vec![keys[0].clone()]);
    assert_eq!(first_regrant.allocated, vec![(keys[1].clone(), p1)]);
    assert!(first_regrant.rebound.is_empty());
    assert_eq!(listeners.registry().active_port(&keys[0]), None);
    assert_eq!(listeners.registry().active_port(&keys[1]), Some(p1));
    assert_eq!(alloc.record(&keys[0]), Some(FakeRecord::Active(p0)));
    assert_eq!(alloc.record(&keys[1]), Some(FakeRecord::Active(p1)));
    assert_eq!(alloc.attempts(), &[p0, p_manual, p1]);
    assert_eq!(echo_roundtrip(p1, b"b-auto").await, b"b-auto");

    // Second failure keeps key a pending and does not disturb key b.
    let second_regrant = listeners.apply_snapshot(&keys, &mut alloc).await;
    assert!(second_regrant.cleaned.is_empty());
    assert_eq!(second_regrant.failed.len(), 1);
    assert_eq!(second_regrant.failed[0].0, keys[0]);
    assert_eq!(second_regrant.pending_cleanup, vec![keys[0].clone()]);
    assert!(second_regrant.allocated.is_empty());
    assert!(second_regrant.rebound.is_empty());
    assert_eq!(listeners.registry().active_port(&keys[0]), None);
    assert_eq!(listeners.registry().active_port(&keys[1]), Some(p1));
    assert_eq!(alloc.attempts(), &[p0, p_manual, p1]);
    assert_eq!(alloc.remove_attempts_for(&keys[0]), 2);

    // Third event completes cleanup for a and allocates it fresh auto.
    let third_regrant = listeners.apply_snapshot(&keys, &mut alloc).await;
    assert_eq!(third_regrant.cleaned, vec![keys[0].clone()]);
    assert!(third_regrant.failed.is_empty());
    assert!(third_regrant.pending_cleanup.is_empty());
    assert_eq!(third_regrant.allocated, vec![(keys[0].clone(), p0)]);
    assert_eq!(alloc.attempts(), &[p0, p_manual, p1, p0]);
    assert_eq!(listeners.registry().active_port(&keys[0]), Some(p0));
    assert_eq!(echo_roundtrip(p0, b"a-auto").await, b"a-auto");
    assert!(TcpStream::connect(("127.0.0.1", p_manual)).await.is_err());
    assert_eq!(listeners.shutdown().await, 2);
}

#[tokio::test]
async fn cancelled_batch_keeps_unrelated_source_isolated_and_cleans_later() {
    let (pool, base) = free_pool(3);
    let (p0, p1, p2) = (base, base + 1, base + 2);
    let p_manual = base + 8;
    let keys = [key("node-a", "a"), key("node-a", "b")];
    let key_c = key("node-c", "c");
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_manual(&keys[1], p_manual);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(
            &[keys[0].clone(), keys[1].clone(), key_c.clone()],
            &mut alloc,
        )
        .await;
    assert_eq!(
        first.allocated,
        vec![(keys[0].clone(), p0), (key_c.clone(), p1)]
    );
    assert_eq!(first.rebound, vec![(keys[1].clone(), p_manual)]);
    assert_eq!(alloc.attempts(), &[p0, p1, p_manual]);

    cancel_at_first_pending(listeners.revoke_source("node-a", &mut alloc)).await;
    assert_eq!(listeners.pending_cleanup(), keys.to_vec());
    assert_eq!(listeners.known_port(&key_c), Some(Some(p1)));
    assert_eq!(listeners.registry().active_port(&key_c), Some(p1));
    assert_eq!(listeners.registry().active_port(&keys[0]), None);
    assert_eq!(listeners.registry().active_port(&keys[1]), None);
    assert_eq!(alloc.record(&key_c), Some(FakeRecord::Active(p1)));
    assert_eq!(echo_roundtrip(p1, b"c-alive").await, b"c-alive");

    // Revoking the unrelated source finishes A's batch cleanup first and then
    // releases C; no binding happens during cleanup.
    let revoke_c = listeners.revoke_source("node-c", &mut alloc).await;
    assert_eq!(revoke_c.cleaned, keys.to_vec());
    assert_eq!(revoke_c.released, vec![key_c.clone()]);
    assert!(revoke_c.failed.is_empty());
    assert!(revoke_c.pending_cleanup.is_empty());
    assert!(listeners.registry().active().is_empty());
    assert!(alloc.record(&key_c).is_none());
    assert_eq!(alloc.attempts(), &[p0, p1, p_manual]);
    for port in [p0, p1, p_manual] {
        let reclaimed = bind_loopback(port).expect("all listener ports must be released");
        reclaimed.release();
    }

    // Re-grant of all three keys allocates fresh auto ports; the stale manual
    // port of b is not restored.
    let regranted = listeners
        .apply_snapshot(
            &[keys[0].clone(), keys[1].clone(), key_c.clone()],
            &mut alloc,
        )
        .await;
    assert_eq!(
        regranted.allocated,
        vec![
            (keys[0].clone(), p0),
            (keys[1].clone(), p1),
            (key_c.clone(), p2)
        ]
    );
    assert_eq!(alloc.attempts(), &[p0, p1, p_manual, p0, p1, p2]);
    assert_eq!(echo_roundtrip(p0, b"a").await, b"a");
    assert_eq!(echo_roundtrip(p1, b"b").await, b"b");
    assert_eq!(echo_roundtrip(p2, b"c").await, b"c");
    assert!(TcpStream::connect(("127.0.0.1", p_manual)).await.is_err());
    assert_eq!(listeners.shutdown().await, 3);
}

#[tokio::test]
async fn old_cleanup_release_triggers_bounded_retry_for_waiting_mapping() {
    let (pool, p0) = free_pool(1);
    let key_a = key("node-a", "alpha");
    let key_b = key("node-b", "beta");
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(first.allocated, vec![(key_a.clone(), p0)]);
    assert_eq!(first.unbound, vec![key_b.clone()]);
    assert_eq!(alloc.attempts(), &[p0]);
    assert_eq!(alloc.retry_calls(), 0);

    cancel_at_first_pending(listeners.revoke_source("node-a", &mut alloc)).await;
    assert_eq!(listeners.pending_cleanup(), vec![key_a.clone()]);
    assert_eq!(listeners.known_port(&key_b), Some(None));
    assert_eq!(listeners.registry().active_port(&key_b), None);
    assert_eq!(alloc.retry_calls(), 0);

    // The repeated revocation has no new batch keys, but the old cleanup
    // actually releases A's port: the same event triggers one bounded retry
    // which allocates the waiting mapping B on that port.
    let repeat = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(repeat.cleaned, vec![key_a.clone()]);
    assert_eq!(repeat.retried, vec![(key_b.clone(), p0)]);
    assert!(repeat.released.is_empty());
    assert!(repeat.failed.is_empty());
    assert!(repeat.pending_cleanup.is_empty());
    assert_eq!(alloc.retry_calls(), 1);
    assert_eq!(alloc.attempts(), &[p0, p0]);
    assert_eq!(
        alloc.attempts_for(p0),
        2,
        "A once and B once, no duplicate bind"
    );
    assert_eq!(alloc.record(&key_b), Some(FakeRecord::Active(p0)));
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(listeners.registry().active_port(&key_b), Some(p0));
    assert_eq!(echo_roundtrip(p0, b"b-retried").await, b"b-retried");
    assert_eq!(alloc.attempts(), &[p0, p0], "echo must not bind again");
    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn old_cleanup_delete_recovery_triggers_retry_for_waiting_mapping() {
    let (pool, p0) = free_pool(1);
    let key_a = key("node-a", "alpha");
    let key_b = key("node-b", "beta");
    let mut alloc = FakeAllocator::new(pool);
    alloc.fail_remove_times(&key_a, 1);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(first.allocated, vec![(key_a.clone(), p0)]);
    assert_eq!(first.unbound, vec![key_b.clone()]);
    assert_eq!(alloc.attempts(), &[p0]);

    // First revocation releases A's listener but its row delete fails; the
    // stale row still claims the pool port, so the bounded retry cannot bind
    // B and makes zero bind attempts.
    let revoked = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(revoked.released, vec![key_a.clone()]);
    assert_eq!(revoked.failed.len(), 1);
    assert_eq!(revoked.failed[0].0, key_a);
    assert!(revoked.retried.is_empty());
    assert_eq!(revoked.pending_cleanup, vec![key_a.clone()]);
    assert_eq!(alloc.attempts(), &[p0]);
    assert_eq!(alloc.retry_calls(), 1);
    assert_eq!(alloc.record(&key_b), Some(FakeRecord::Unallocated));
    assert_eq!(listeners.registry().active_port(&key_b), None);
    assert_eq!(listeners.known_port(&key_b), Some(None));

    // The repeated revocation deletes the stale row; the row deletion counts
    // as a release and triggers one bounded retry that binds B on the port.
    let repeat = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(repeat.cleaned, vec![key_a.clone()]);
    assert_eq!(repeat.retried, vec![(key_b.clone(), p0)]);
    assert!(repeat.released.is_empty());
    assert!(repeat.failed.is_empty());
    assert!(repeat.pending_cleanup.is_empty());
    assert_eq!(alloc.retry_calls(), 2);
    assert_eq!(alloc.attempts(), &[p0, p0]);
    assert_eq!(alloc.record(&key_b), Some(FakeRecord::Active(p0)));
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(listeners.registry().active_port(&key_b), Some(p0));
    assert_eq!(echo_roundtrip(p0, b"b-recovered").await, b"b-recovered");
    assert_eq!(alloc.attempts(), &[p0, p0], "echo must not bind again");
    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn cancelled_snapshot_reentry_release_triggers_retry_for_waiting_mapping() {
    let (pool, p0) = free_pool(1);
    let key_a = key("node-a", "alpha");
    let key_b = key("node-b", "beta");
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(first.allocated, vec![(key_a.clone(), p0)]);
    assert_eq!(first.unbound, vec![key_b.clone()]);

    cancel_at_first_pending(listeners.apply_snapshot(std::slice::from_ref(&key_b), &mut alloc))
        .await;
    assert_eq!(listeners.pending_cleanup(), vec![key_a.clone()]);
    assert_eq!(alloc.retry_calls(), 0);

    // The repeated snapshot has no new removal batch; old cleanup releases the
    // port and the merged release trigger retries the waiting mapping once.
    let repeat = listeners
        .apply_snapshot(std::slice::from_ref(&key_b), &mut alloc)
        .await;
    assert_eq!(repeat.cleaned, vec![key_a.clone()]);
    assert_eq!(repeat.retried, vec![(key_b.clone(), p0)]);
    assert!(repeat.removed.is_empty());
    assert!(repeat.failed.is_empty());
    assert!(repeat.pending_cleanup.is_empty());
    assert_eq!(alloc.retry_calls(), 1);
    assert_eq!(alloc.attempts(), &[p0, p0]);
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(listeners.registry().active_port(&key_b), Some(p0));
    assert_eq!(
        echo_roundtrip(p0, b"b-after-snapshot-cancel").await,
        b"b-after-snapshot-cancel"
    );
    assert_eq!(alloc.attempts(), &[p0, p0]);
    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn mixed_old_and_new_release_triggers_single_bounded_retry_per_event() {
    let (pool, base) = free_pool(2);
    let (p0, p1) = (base, base + 1);
    let key_old = key("node-a", "old");
    let key_new = key("node-b", "new");
    let wait_1 = key("node-c", "w1");
    let wait_2 = key("node-c", "w2");
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(
            &[
                key_old.clone(),
                key_new.clone(),
                wait_1.clone(),
                wait_2.clone(),
            ],
            &mut alloc,
        )
        .await;
    assert_eq!(
        first.allocated,
        vec![(key_old.clone(), p0), (key_new.clone(), p1)]
    );
    assert_eq!(first.unbound, vec![wait_1.clone(), wait_2.clone()]);
    assert_eq!(alloc.attempts(), &[p0, p1]);
    assert_eq!(alloc.retry_calls(), 0);

    // Cancelled revocation leaves key_old pending cleanup with its stop begun.
    cancel_at_first_pending(listeners.revoke_source("node-a", &mut alloc)).await;
    assert_eq!(listeners.pending_cleanup(), vec![key_old.clone()]);
    assert_eq!(alloc.retry_calls(), 0);

    // Revoking node-b in the next event releases key_new's port while the
    // old cleanup releases key_old's port: one merged bounded retry pass
    // allocates both waiting mappings, each bound exactly once.
    let merged = listeners.revoke_source("node-b", &mut alloc).await;
    assert_eq!(merged.cleaned, vec![key_old.clone()]);
    assert_eq!(merged.released, vec![key_new.clone()]);
    assert_eq!(
        merged.retried,
        vec![(wait_1.clone(), p0), (wait_2.clone(), p1)]
    );
    assert!(merged.failed.is_empty());
    assert!(merged.pending_cleanup.is_empty());
    assert_eq!(
        alloc.retry_calls(),
        1,
        "exactly one merged bounded retry pass"
    );
    assert_eq!(alloc.attempts(), &[p0, p1, p0, p1]);
    assert_eq!(alloc.attempts_for(p0), 2);
    assert_eq!(alloc.attempts_for(p1), 2);
    assert_eq!(listeners.registry().active_port(&key_old), None);
    assert_eq!(listeners.registry().active_port(&key_new), None);
    assert_eq!(listeners.registry().active_port(&wait_1), Some(p0));
    assert_eq!(listeners.registry().active_port(&wait_2), Some(p1));
    assert_eq!(echo_roundtrip(p0, b"w1").await, b"w1");
    assert_eq!(echo_roundtrip(p1, b"w2").await, b"w2");
    assert_eq!(
        alloc.attempts(),
        &[p0, p1, p0, p1],
        "echo must not bind again"
    );
    assert_eq!(listeners.shutdown().await, 2);
}

#[tokio::test]
async fn no_release_events_do_not_trigger_retry_or_bind() {
    let (pool, p0) = free_pool(1);
    let key_a = key("node-a", "alpha");
    let key_b = key("node-b", "beta");
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(first.allocated, vec![(key_a.clone(), p0)]);
    assert_eq!(first.unbound, vec![key_b.clone()]);
    assert_eq!(alloc.attempts(), &[p0]);
    assert_eq!(alloc.retry_calls(), 0);

    // Revoking an unknown source releases nothing and must not trigger retry.
    let empty = listeners.revoke_source("node-unknown", &mut alloc).await;
    assert_eq!(empty, RevokeOutcome::default());
    assert_eq!(alloc.retry_calls(), 0);
    assert_eq!(alloc.attempts(), &[p0]);
    assert_eq!(listeners.registry().active_port(&key_b), None);

    // A repeated snapshot with no removals and no pending cleanup is a no-op:
    // B is still unallocated (its snapshot-sync rebind finds no free
    // candidate) and no retry pass runs or binds anything.
    let repeat = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(repeat, SnapshotOutcome::default());
    assert_eq!(alloc.retry_calls(), 0);
    assert_eq!(alloc.attempts(), &[p0]);
    assert_eq!(listeners.registry().active_port(&key_a), Some(p0));
    assert_eq!(listeners.registry().active_port(&key_b), None);
    assert_eq!(echo_roundtrip(p0, b"a-only").await, b"a-only");
    assert_eq!(alloc.attempts(), &[p0]);
    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn unassigned_direct_revoke_does_not_retry_or_bind() {
    let (pool, p0) = free_pool(1);
    let key_a = key("node-a", "alpha");
    let key_b = key("node-b", "beta");
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let blocker = occupy_v4(p0);
    let first = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert!(first.allocated.is_empty());
    assert_eq!(first.unbound, vec![key_a.clone(), key_b.clone()]);
    assert_eq!(alloc.attempts(), &[p0, p0]);
    assert_eq!(alloc.retry_calls(), 0);
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Unallocated));
    assert_eq!(alloc.record(&key_b), Some(FakeRecord::Unallocated));
    drop(blocker);

    // Revoking A deletes a port-less unallocated row: no listener stopped and
    // no port reservation released, so no retry pass runs and B is not bound.
    let revoked = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(revoked.released, vec![key_a.clone()]);
    assert!(revoked.retried.is_empty());
    assert!(revoked.cleaned.is_empty());
    assert!(revoked.failed.is_empty());
    assert!(revoked.pending_cleanup.is_empty());
    assert_eq!(
        alloc.retry_calls(),
        0,
        "port-less row deletion is not a release"
    );
    assert_eq!(alloc.attempts(), &[p0, p0], "no new bind attempt");
    assert_eq!(alloc.remove_attempts_for(&key_a), 1);
    assert_eq!(alloc.record(&key_a), None);
    assert_eq!(alloc.record(&key_b), Some(FakeRecord::Unallocated));
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(listeners.registry().active_port(&key_b), None);
    assert!(listeners.registry().active().is_empty());
    assert_eq!(listeners.shutdown().await, 0);
}

#[tokio::test]
async fn unassigned_snapshot_removal_skips_release_retry_and_keeps_snapshot_sync() {
    let (pool, p0) = free_pool(1);
    let key_a = key("node-a", "alpha");
    let key_b = key("node-b", "beta");
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let blocker = occupy_v4(p0);
    let first = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(first.unbound, vec![key_a.clone(), key_b.clone()]);
    assert_eq!(alloc.attempts(), &[p0, p0]);
    drop(blocker);

    let removed = listeners
        .apply_snapshot(std::slice::from_ref(&key_b), &mut alloc)
        .await;
    assert_eq!(removed.removed, vec![key_a.clone()]);
    assert!(removed.retried.is_empty());
    assert!(removed.cleaned.is_empty());
    assert!(removed.failed.is_empty());
    assert!(removed.pending_cleanup.is_empty());
    assert_eq!(
        alloc.retry_calls(),
        0,
        "snapshot removal of an unallocated row releases nothing"
    );
    // Snapshot-sync rebind for the known listener-less key B remains legal
    // and binds B once now that the external blocker is gone; this is not a
    // release-triggered retry (retry_calls stays 0).
    assert_eq!(alloc.attempts(), &[p0, p0, p0]);
    assert_eq!(removed.rebound, vec![(key_b.clone(), p0)]);
    assert_eq!(alloc.record(&key_a), None);
    assert_eq!(alloc.record(&key_b), Some(FakeRecord::Active(p0)));
    assert_eq!(listeners.registry().active_port(&key_b), Some(p0));
    assert_eq!(
        echo_roundtrip(p0, b"b-snapshot-sync").await,
        b"b-snapshot-sync"
    );
    assert_eq!(alloc.attempts(), &[p0, p0, p0], "echo must not bind again");
    assert_eq!(alloc.attempts_for(p0), 3);
    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn conflict_reservation_release_triggers_bounded_retry_for_waiting_mapping() {
    let (pool, p0) = free_pool(1);
    let key_a = key("node-a", "alpha");
    let key_b = key("node-b", "beta");
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_active(&key_a, p0);
    alloc.seed_unallocated(&key_b);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let blocker = occupy_v4(p0);
    let restored = listeners.restore(&mut alloc).await.expect("restore");
    assert!(restored.installed.is_empty());
    assert_eq!(restored.unbound, vec![key_a.clone(), key_b.clone()]);
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Conflict(p0)));
    assert_eq!(alloc.record(&key_b), Some(FakeRecord::Unallocated));
    assert_eq!(
        alloc.attempts(),
        &[p0],
        "restore probes A's historical port once"
    );
    assert_eq!(alloc.retry_calls(), 0);
    assert!(listeners.registry().active().is_empty());
    drop(blocker);

    // A has no listener but its conflict row keeps the port reservation.
    // Revoking A deletes that row: the reservation release triggers one
    // bounded retry which binds B on the freed port.
    let revoked = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(revoked.released, vec![key_a.clone()]);
    assert_eq!(revoked.retried, vec![(key_b.clone(), p0)]);
    assert!(revoked.cleaned.is_empty());
    assert!(revoked.failed.is_empty());
    assert!(revoked.pending_cleanup.is_empty());
    assert_eq!(alloc.retry_calls(), 1);
    assert_eq!(alloc.attempts(), &[p0, p0]);
    assert_eq!(alloc.attempts_for(p0), 2);
    assert_eq!(alloc.record(&key_b), Some(FakeRecord::Active(p0)));
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(listeners.registry().active_port(&key_b), Some(p0));
    assert_eq!(
        echo_roundtrip(p0, b"b-after-conflict-release").await,
        b"b-after-conflict-release"
    );
    assert_eq!(alloc.attempts(), &[p0, p0], "echo must not bind again");
    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn unassigned_delete_failure_recovery_does_not_retry_or_bind() {
    let (pool, p0) = free_pool(1);
    let key_a = key("node-a", "alpha");
    let key_b = key("node-b", "beta");
    let mut alloc = FakeAllocator::new(pool);
    alloc.fail_remove_times(&key_a, 1);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let blocker = occupy_v4(p0);
    let first = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(first.unbound, vec![key_a.clone(), key_b.clone()]);
    assert_eq!(alloc.attempts(), &[p0, p0]);
    drop(blocker);

    // First revoke: deleting the port-less row fails; nothing was released,
    // so no retry runs and the row stays pending.
    let revoked = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(revoked.released, vec![key_a.clone()]);
    assert!(revoked.retried.is_empty());
    assert!(revoked.cleaned.is_empty());
    assert_eq!(revoked.failed.len(), 1);
    assert_eq!(revoked.failed[0].0, key_a);
    assert_eq!(revoked.pending_cleanup, vec![key_a.clone()]);
    assert_eq!(alloc.retry_calls(), 0);
    assert_eq!(alloc.attempts(), &[p0, p0]);
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Unallocated));
    assert_eq!(listeners.registry().active_port(&key_b), None);

    // Recovery: the pending row is finally deleted, still a port-less row, so
    // recovery must not trigger retry or bind B either.
    let recovered = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(recovered.cleaned, vec![key_a.clone()]);
    assert!(recovered.retried.is_empty());
    assert!(recovered.failed.is_empty());
    assert!(recovered.pending_cleanup.is_empty());
    assert_eq!(alloc.retry_calls(), 0);
    assert_eq!(alloc.attempts(), &[p0, p0]);
    assert_eq!(alloc.remove_attempts_for(&key_a), 2);
    assert_eq!(alloc.record(&key_a), None);
    assert_eq!(alloc.record(&key_b), Some(FakeRecord::Unallocated));
    assert_eq!(listeners.registry().active_port(&key_b), None);
    assert!(listeners.registry().active().is_empty());
    assert_eq!(listeners.shutdown().await, 0);
}

#[tokio::test]
async fn direct_revoke_and_delete_recovery_share_release_retry_assertions() {
    let key_a = key("node-a", "alpha");
    let key_b = key("node-b", "beta");

    // Scenario 1: direct revoke of a listener-owning mapping.
    let (pool, p0) = free_pool(1);
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());
    let first = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(first.allocated, vec![(key_a.clone(), p0)]);
    assert_eq!(first.unbound, vec![key_b.clone()]);
    assert_eq!(alloc.attempts(), &[p0]);
    assert_eq!(alloc.retry_calls(), 0);
    let revoked = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(revoked.released, vec![key_a.clone()]);
    assert_eq!(revoked.retried, vec![(key_b.clone(), p0)]);
    assert_eq!(revoked.failed.len(), 0);
    // Recorded retry count / bind delta for the direct revoke event.
    assert_eq!(alloc.retry_calls(), 1, "direct revoke: one retry");
    assert_eq!(alloc.attempts().len() - 1, 1, "direct revoke: +1 bind");
    assert_eq!(alloc.attempts(), &[p0, p0]);
    assert_eq!(alloc.attempts_for(p0), 2);
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(listeners.registry().active_port(&key_b), Some(p0));
    assert_eq!(echo_roundtrip(p0, b"direct").await, b"direct");
    assert_eq!(alloc.attempts(), &[p0, p0], "echo must not bind again");
    assert_eq!(listeners.shutdown().await, 1);

    // Scenario 2: same mapping, row deletion fails once then recovers.
    let (pool, p0) = free_pool(1);
    let mut alloc = FakeAllocator::new(pool);
    alloc.fail_remove_times(&key_a, 1);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());
    let first = listeners
        .apply_snapshot(&[key_a.clone(), key_b.clone()], &mut alloc)
        .await;
    assert_eq!(first.allocated, vec![(key_a.clone(), p0)]);
    assert_eq!(first.unbound, vec![key_b.clone()]);
    // Event 1: listener stop releases the port; retry runs once while the
    // stale row still reserves the port, so zero new bind and delete fails.
    let revoked = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(revoked.released, vec![key_a.clone()]);
    assert!(revoked.retried.is_empty());
    assert_eq!(revoked.failed.len(), 1);
    assert_eq!(revoked.pending_cleanup, vec![key_a.clone()]);
    assert_eq!(alloc.retry_calls(), 1, "failed delete event: one retry");
    assert_eq!(alloc.attempts(), &[p0], "blocked retry binds nothing");
    assert_eq!(listeners.registry().active_port(&key_b), None);
    // Event 2: recovery deletes the row; releasing the reservation adds one
    // bounded retry which binds B once.
    let recovered = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(recovered.cleaned, vec![key_a.clone()]);
    assert_eq!(recovered.retried, vec![(key_b.clone(), p0)]);
    assert_eq!(alloc.retry_calls(), 2, "recovery: +1 retry");
    assert_eq!(alloc.attempts().len() - 1, 1, "recovery: +1 bind");
    assert_eq!(alloc.attempts(), &[p0, p0]);
    assert_eq!(alloc.attempts_for(p0), 2);
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(listeners.registry().active_port(&key_b), Some(p0));
    assert_eq!(echo_roundtrip(p0, b"recovered").await, b"recovered");
    assert_eq!(alloc.attempts(), &[p0, p0], "echo must not bind again");
    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn conflict_reservation_delete_failure_recovery_retries_exactly_once() {
    let (pool, p0) = free_pool(1);
    let key_a = key("node-a", "alpha");
    let key_b = key("node-b", "beta");
    let mut alloc = FakeAllocator::new(pool);
    alloc.seed_active(&key_a, p0);
    alloc.seed_unallocated(&key_b);
    alloc.fail_remove_times(&key_a, 1);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let blocker = occupy_v4(p0);
    let restored = listeners.restore(&mut alloc).await.expect("restore");
    assert!(restored.installed.is_empty());
    assert_eq!(restored.unbound, vec![key_a.clone(), key_b.clone()]);
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Conflict(p0)));
    assert_eq!(alloc.record(&key_b), Some(FakeRecord::Unallocated));
    assert_eq!(alloc.attempts(), &[p0]);
    assert_eq!(alloc.retry_calls(), 0);
    drop(blocker);

    // First revoke: deleting the conflict row fails. No listener stopped and
    // the reservation was not released, so no retry runs and B stays waiting.
    let revoked = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(revoked.released, vec![key_a.clone()]);
    assert!(revoked.retried.is_empty());
    assert!(revoked.cleaned.is_empty());
    assert_eq!(revoked.failed.len(), 1);
    assert_eq!(revoked.failed[0].0, key_a);
    assert_eq!(revoked.pending_cleanup, vec![key_a.clone()]);
    assert_eq!(
        alloc.retry_calls(),
        0,
        "failed conflict delete releases nothing"
    );
    assert_eq!(
        alloc.attempts(),
        &[p0],
        "no bind attempt while reservation remains"
    );
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Conflict(p0)));
    assert_eq!(alloc.record(&key_b), Some(FakeRecord::Unallocated));
    assert_eq!(listeners.registry().active_port(&key_b), None);
    assert!(listeners.registry().active().is_empty());

    // Recovery: the pending conflict row is deleted, releasing its port
    // reservation and triggering exactly one bounded retry that binds B once.
    let recovered = listeners.revoke_source("node-a", &mut alloc).await;
    assert_eq!(recovered.cleaned, vec![key_a.clone()]);
    assert_eq!(recovered.retried, vec![(key_b.clone(), p0)]);
    assert!(recovered.released.is_empty());
    assert!(recovered.failed.is_empty());
    assert!(recovered.pending_cleanup.is_empty());
    assert_eq!(
        alloc.retry_calls(),
        1,
        "recovery triggers exactly one retry"
    );
    assert_eq!(
        alloc.attempts(),
        &[p0, p0],
        "recovery adds exactly one bind"
    );
    assert_eq!(alloc.attempts_for(p0), 2);
    assert_eq!(alloc.record(&key_a), None);
    assert_eq!(alloc.record(&key_b), Some(FakeRecord::Active(p0)));
    assert_eq!(listeners.registry().active_port(&key_a), None);
    assert_eq!(listeners.registry().active_port(&key_b), Some(p0));
    assert_eq!(echo_roundtrip(p0, b"b-recovered").await, b"b-recovered");
    assert_eq!(alloc.attempts(), &[p0, p0], "echo must not bind again");
    assert_eq!(
        alloc.retry_calls(),
        1,
        "echo must not trigger another retry"
    );
    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn replace_listener_installs_new_and_releases_old_port() {
    let (pool, base) = free_pool(1);
    let p_pool = base;
    let p_manual = base + 8;
    let key_a = key("node-a", "manual-svc");
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    let first = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(first.allocated, vec![(key_a.clone(), p_pool)]);
    assert_eq!(echo_roundtrip(p_pool, b"before").await, b"before");

    // An established connection on the old port stays alive across the
    // manual port replacement: only the accept loops stop.
    let mut live = tokio::time::timeout(IO_TIMEOUT, TcpStream::connect(("127.0.0.1", p_pool)))
        .await
        .expect("connect timed out")
        .expect("connect must succeed");
    live.write_all(b"live").await.expect("write on old port");
    let mut echoed = [0u8; 4];
    tokio::time::timeout(IO_TIMEOUT, live.read_exact(&mut echoed))
        .await
        .expect("echo timed out")
        .expect("echo read must succeed");
    assert_eq!(&echoed, b"live");

    // The manual port is bound first (the old listener keeps the pool port),
    // then the replacement installs the new listener and stops the old one.
    let handle =
        bind_loopback(p_manual).expect("the manual port must bind while the old listener runs");
    listeners
        .replace_listener(key_a.clone(), handle)
        .await
        .expect("listener replacement");
    assert_eq!(listeners.known_port(&key_a), Some(Some(p_manual)));
    assert_eq!(listeners.registry().active_port(&key_a), Some(p_manual));
    // The established connection keeps forwarding after the replacement.
    live.write_all(b"after")
        .await
        .expect("write after replacement");
    let mut echoed = [0u8; 5];
    tokio::time::timeout(IO_TIMEOUT, live.read_exact(&mut echoed))
        .await
        .expect("post-replacement echo timed out")
        .expect("post-replacement echo read must succeed");
    assert_eq!(&echoed, b"after");
    drop(live);
    assert_eq!(echo_roundtrip(p_manual, b"new-port").await, b"new-port");
    // The old port was released before replace_listener returned.
    let reclaimed =
        bind_loopback(p_pool).expect("the old port must be released by the replacement");
    reclaimed.release();
    assert!(
        TcpStream::connect(("127.0.0.1", p_pool)).await.is_err(),
        "the replaced listener must not accept connections"
    );
    // The allocation double still holds the old record; the replacement is a
    // listener-layer operation only.
    assert_eq!(alloc.record(&key_a), Some(FakeRecord::Active(p_pool)));

    assert_eq!(listeners.shutdown().await, 1);
}

#[tokio::test]
async fn replace_listener_failure_leaves_the_known_state_untouched() {
    let (pool, base) = free_pool(1);
    let key_a = key("node-a", "svc");
    let mut alloc = FakeAllocator::new(pool);
    let gate = ToggleGate::new(true);
    let mut listeners = DirectoryListeners::new(gate);
    let first = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(first.allocated, vec![(key_a.clone(), base)]);
    // A shut-down registry rejects the replacement: the consumed handle is
    // closed and the known state is untouched.
    assert_eq!(listeners.shutdown().await, 1);
    let handle = bind_loopback(base + 8).expect("bind for the failed replacement");
    let failure = listeners
        .replace_listener(key_a.clone(), handle)
        .await
        .expect_err("a shut-down registry must reject the replacement");
    assert!(failure.message.contains("shut down"));
    assert_eq!(listeners.known_port(&key_a), Some(Some(base)));
    // The failed install closed the handle: its port is free again.
    let reclaimed = bind_loopback(base + 8).expect("the failed handle must be closed");
    reclaimed.release();
}

#[tokio::test]
async fn management_retry_pass_touches_only_known_unallocated_rows() {
    let (pool, base) = free_pool(1);
    let key_a = key("node-a", "alpha");
    let stray = key("node-z", "stray-row");
    let mut alloc = FakeAllocator::new(pool);
    // A persisted unallocated row that the coordinator does not know.
    alloc.seed_unallocated(&stray);
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let mut listeners = DirectoryListeners::new(gate);
    listeners.registry().attach_sink(sink.clone());

    // The pool port is externally occupied: A ends unallocated but known.
    let blocker = occupy_v4(base);
    let first = listeners
        .apply_snapshot(std::slice::from_ref(&key_a), &mut alloc)
        .await;
    assert_eq!(first.unbound, vec![key_a.clone()]);
    assert_eq!(listeners.known_port(&key_a), Some(None));
    assert_eq!(alloc.record(&stray), Some(FakeRecord::Unallocated));
    drop(blocker);

    // One bounded retry pass installs A on the freed pool port; the stray
    // row is not known and is never touched.
    let outcome = listeners.retry_listener_less(&mut alloc).await;
    assert!(outcome.batch_error.is_none());
    assert_eq!(outcome.installed, vec![(key_a.clone(), base)]);
    assert!(outcome.failed.is_empty());
    assert_eq!(listeners.known_port(&key_a), Some(Some(base)));
    assert_eq!(echo_roundtrip(base, b"retried").await, b"retried");
    assert_eq!(alloc.retry_keys_calls, 1);
    assert_eq!(alloc.last_retry_keys, vec![key_a.clone()]);
    assert_eq!(
        alloc.record(&stray),
        Some(FakeRecord::Unallocated),
        "an unknown row must stay untouched"
    );
    assert_eq!(listeners.registry().active_port(&stray), None);

    // A second pass finds no listener-less known key: no further call.
    let outcome = listeners.retry_listener_less(&mut alloc).await;
    assert!(outcome.installed.is_empty());
    assert!(outcome.failed.is_empty());
    assert_eq!(alloc.retry_keys_calls, 1, "the pass is bounded to one call");

    assert_eq!(listeners.shutdown().await, 1);
}
