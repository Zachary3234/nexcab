//! Isolation experiment for the P5 upstream connection pool (CAB-008/014).
//!
//! The fixture upstream numbers every accepted connection and records which
//! connection served each request plus which connections closed. Reuse and
//! isolation are therefore proven from upstream-side connection numbering,
//! as the frozen contract requires, over real loopback TCP sockets.
//!
//! These tests exercise the pool core in isolation. Wiring the pool into the
//! production proxy path (Hyper HTTP/1 adapter reuse) is a separate gated
//! step after independent review; nothing here changes production behavior.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nexcab_gateway::pool::{
    AcquireError, CallerDomain, KeyStats, Lease, PoolKey, PoolLimits, PoolStats, UpstreamDialer,
    UpstreamPool,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// Polls `predicate` until it holds or the budget expires.
async fn wait_until<F: Fn() -> bool>(budget: Duration, predicate: F) -> bool {
    let deadline = Instant::now() + budget;
    while Instant::now() < deadline {
        if predicate() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    predicate()
}

/// Whether the fixture served `path` on connection `id`.
fn served_has(served: &[(u64, String)], id: u64, path: &str) -> bool {
    served
        .iter()
        .any(|(served_id, served_path)| *served_id == id && served_path == path)
}

/// Waits until the fixture has numbered `count` accepted connections.
///
/// A dial completes when the kernel finishes the handshake, before the
/// fixture's accept loop assigns the connection ID, so count assertions
/// must wait for the accept task instead of racing it.
async fn wait_for_accepts(upstream: &NumberedUpstream, count: usize) {
    assert!(
        wait_until(Duration::from_secs(2), || upstream.accept_count() == count).await,
        "fixture must accept {count} connections, got {}",
        upstream.accept_count()
    );
}

/// Waits until one key has a queued waiter.
async fn wait_for_queued(
    pool: &Arc<UpstreamPool<TcpStream>>,
    key: &PoolKey,
    budget: Duration,
) -> bool {
    wait_until(budget, || key_stats(pool, key).queued > 0).await
}

/// One numbered loopback upstream fixture.
///
/// Every accepted connection receives a monotonically increasing ID. The
/// fixture records accepts, the (connection ID, request path) pairs it
/// served, and the connection IDs whose streams reached EOF (client or pool
/// closed them).
struct NumberedUpstream {
    addr: SocketAddr,
    state: Arc<FixtureState>,
    stop: watch::Sender<bool>,
    accept_task: JoinHandle<()>,
}

struct FixtureState {
    accepts: Mutex<Vec<u64>>,
    served: Mutex<Vec<(u64, String)>>,
    closed: Mutex<Vec<u64>>,
    next_id: AtomicUsize,
}

impl NumberedUpstream {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind fixture");
        let addr = listener.local_addr().expect("fixture addr");
        let state = Arc::new(FixtureState {
            accepts: Mutex::new(Vec::new()),
            served: Mutex::new(Vec::new()),
            closed: Mutex::new(Vec::new()),
            next_id: AtomicUsize::new(1),
        });
        let (stop, _) = watch::channel(false);
        let accept_task = {
            let state = Arc::clone(&state);
            let mut stop_rx = stop.subscribe();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        accepted = listener.accept() => {
                            match accepted {
                                Ok((stream, _peer)) => {
                                    let id = state.next_id.fetch_add(1, Ordering::SeqCst) as u64;
                                    state.accepts.lock().expect("accepts").push(id);
                                    let state = Arc::clone(&state);
                                    let conn_stop = stop_rx.clone();
                                    tokio::spawn(async move {
                                        serve_connection(id, stream, state, conn_stop).await;
                                    });
                                }
                                Err(_) => break,
                            }
                        }
                        _ = stop_rx.changed() => break,
                    }
                }
            })
        };
        Self {
            addr,
            state,
            stop,
            accept_task,
        }
    }

    fn addr_string(&self) -> String {
        self.addr.to_string()
    }

    fn accept_count(&self) -> usize {
        self.state.accepts.lock().expect("accepts").len()
    }

    fn accepted_ids(&self) -> Vec<u64> {
        self.state.accepts.lock().expect("accepts").clone()
    }

    fn served(&self) -> Vec<(u64, String)> {
        self.state.served.lock().expect("served").clone()
    }

    fn closed_ids(&self) -> Vec<u64> {
        self.state.closed.lock().expect("closed").clone()
    }

    async fn shutdown(self) {
        let _ = self.stop.send(true);
        let _ = self.accept_task.await;
    }
}

/// Serves keep-alive HTTP/1.1 on one numbered connection until the peer
/// closes or the fixture is stopped.
async fn serve_connection(
    id: u64,
    mut stream: TcpStream,
    state: Arc<FixtureState>,
    mut stop: watch::Receiver<bool>,
) {
    let mut buffer = Vec::new();
    loop {
        // Read one request head line-by-line; requests in this experiment
        // carry no body.
        let mut head_done = false;
        let mut path = String::new();
        let mut first_line = true;
        while !head_done {
            let mut byte = [0u8; 1];
            let read = tokio::select! {
                result = stream.read(&mut byte) => result,
                _ = stop.changed() => {
                    drop(stream);
                    state.closed.lock().expect("closed").push(id);
                    return;
                }
            };
            match read {
                Ok(0) => {
                    drop(stream);
                    state.closed.lock().expect("closed").push(id);
                    return;
                }
                Ok(_) => {
                    buffer.push(byte[0]);
                    if buffer.len() > 8192 {
                        drop(stream);
                        state.closed.lock().expect("closed").push(id);
                        return;
                    }
                    if buffer.ends_with(b"\n") {
                        let line = String::from_utf8_lossy(&buffer).trim_end().to_string();
                        buffer.clear();
                        if line.is_empty() {
                            head_done = true;
                        } else if first_line {
                            if let Some((_, rest)) = line.split_once(' ') {
                                path = rest.split_whitespace().next().unwrap_or("").to_string();
                            }
                            first_line = false;
                        }
                    }
                }
                Err(_) => {
                    drop(stream);
                    state.closed.lock().expect("closed").push(id);
                    return;
                }
            }
        }
        state.served.lock().expect("served").push((id, path));
        let response = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        if stream.write_all(response).await.is_err() || stream.flush().await.is_err() {
            drop(stream);
            state.closed.lock().expect("closed").push(id);
            return;
        }
    }
}

/// Dialer connecting every key's authority to the fixture address recorded
/// in `routes`.
fn dialer_for(routes: HashMap<String, SocketAddr>) -> UpstreamDialer<TcpStream> {
    Arc::new(move |key: &PoolKey| {
        let addr = *routes
            .get(&key.authority)
            .expect("dialer knows the key authority");
        Box::pin(async move { TcpStream::connect(addr).await })
    })
}

fn single_dialer(upstream: &NumberedUpstream) -> UpstreamDialer<TcpStream> {
    let mut routes = HashMap::new();
    routes.insert(upstream.addr_string(), upstream.addr);
    dialer_for(routes)
}

/// Writes one keep-alive GET request.
async fn write_get(stream: &mut TcpStream, path: &str) {
    stream
        .write_all(format!("GET {path} HTTP/1.1\r\nHost: numbered-upstream\r\n\r\n").as_bytes())
        .await
        .expect("write request");
    stream.flush().await.expect("flush request");
}

/// Reads one full keep-alive response head plus body.
async fn read_response(stream: &mut TcpStream) -> String {
    let mut head = Vec::new();
    let mut line = Vec::new();
    let mut content_length = 0usize;
    loop {
        let mut byte = [0u8; 1];
        stream.read_exact(&mut byte).await.expect("read response");
        head.push(byte[0]);
        line.push(byte[0]);
        if head.len() > 8192 {
            panic!("response head exceeds fixture limit");
        }
        if byte[0] == b'\n' {
            let text = String::from_utf8_lossy(&line).trim_end().to_string();
            line.clear();
            if text.is_empty() {
                break;
            }
            if let Some((name, value)) = text.split_once(':')
                && name.eq_ignore_ascii_case("content-length")
            {
                content_length = value.trim().parse().expect("fixture content-length");
            }
        }
    }
    let mut body = vec![0u8; content_length];
    if !body.is_empty() {
        stream
            .read_exact(&mut body)
            .await
            .expect("read response body");
    }
    let head_text = String::from_utf8_lossy(&head).to_string();
    format!("{head_text}{}", String::from_utf8_lossy(&body))
}

/// Acquires a lease with an always-valid key and a never-stale probe.
async fn acquire_lease<S>(
    pool: &Arc<UpstreamPool<S>>,
    key: PoolKey,
) -> Result<Lease<S>, AcquireError> {
    pool.acquire(key, || true, |_stream| false).await
}

fn key_stats(pool: &Arc<UpstreamPool<TcpStream>>, key: &PoolKey) -> KeyStats {
    pool.key_stats(key).expect("key is tracked")
}

fn pool_stats(pool: &Arc<UpstreamPool<TcpStream>>) -> PoolStats {
    pool.stats()
}

/// One connection serves many sequential requests on the same key: the
/// upstream accept count stays at one and every request is served by the
/// first connection ID.
#[tokio::test]
async fn sequential_requests_reuse_one_connection() {
    let upstream = NumberedUpstream::start().await;
    let pool = UpstreamPool::new(single_dialer(&upstream), PoolLimits::default());
    let key = PoolKey::local("svc-a", upstream.addr_string());

    for index in 0..5 {
        let mut lease = acquire_lease(&pool, key.clone()).await.expect("acquire");
        write_get(lease.stream_mut(), &format!("/req{index}")).await;
        let response = read_response(lease.stream_mut()).await;
        assert!(response.contains("200 OK"), "response: {response}");
        lease.mark_clean();
        drop(lease);
    }

    wait_for_accepts(&upstream, 1).await;
    assert_eq!(
        upstream.accept_count(),
        1,
        "five requests must reuse one connection"
    );
    let ids = upstream.accepted_ids();
    let served = upstream.served();
    assert_eq!(served.len(), 5);
    for (conn_id, path) in &served {
        assert_eq!(
            *conn_id, ids[0],
            "request {path} must be served by connection {}",
            ids[0]
        );
    }
    let stats = pool_stats(&pool);
    assert_eq!(stats.in_flight_total, 0);
    assert_eq!(stats.idle_total, 1);
    upstream.shutdown().await;
}

/// Different entries, authorities, and caller domains never share a pooled
/// connection: each key gets its own upstream connection numbering.
#[tokio::test]
async fn entries_authorities_and_domains_isolate_connections() {
    let up1 = NumberedUpstream::start().await;
    let up2 = NumberedUpstream::start().await;
    let mut routes = HashMap::new();
    routes.insert(up1.addr_string(), up1.addr);
    routes.insert(up2.addr_string(), up2.addr);
    let pool = UpstreamPool::new(dialer_for(routes), PoolLimits::default());
    let auth1 = up1.addr_string();
    let auth2 = up2.addr_string();
    let key_a = PoolKey::local("svc-a", auth1.clone());
    let key_b = PoolKey::local("svc-b", auth1.clone());
    let key_c = PoolKey::local("svc-a", auth2.clone());
    let key_d = PoolKey {
        entry_id: "svc-a".to_string(),
        authority: auth1.clone(),
        domain: CallerDomain::Owner {
            peer_node_id: "peer-1".to_string(),
            grant_epoch: 3,
            session_generation: 7,
        },
    };

    for (key, path) in [
        (key_a.clone(), "/a1"),
        (key_b.clone(), "/b1"),
        (key_a.clone(), "/a2"),
        (key_c.clone(), "/c1"),
        (key_d.clone(), "/d1"),
    ] {
        let mut lease = acquire_lease(&pool, key).await.expect("acquire");
        write_get(lease.stream_mut(), path).await;
        read_response(lease.stream_mut()).await;
        lease.mark_clean();
        drop(lease);
    }

    wait_for_accepts(&up1, 3).await;
    wait_for_accepts(&up2, 1).await;
    assert_eq!(
        up1.accept_count(),
        3,
        "up1 serves keys a/b/d on separate connections"
    );
    assert_eq!(
        up2.accept_count(),
        1,
        "up2 serves key c on its own connection"
    );
    let ids1 = up1.accepted_ids();
    let served1 = up1.served();
    // Connection 1 served svc-a twice; svc-b and the owner-domain key each
    // got a fresh connection and were never mixed into another key's pool.
    assert!(served_has(&served1, ids1[0], "/a1"));
    assert!(served_has(&served1, ids1[1], "/b1"));
    assert!(served_has(&served1, ids1[0], "/a2"));
    assert!(served_has(&served1, ids1[2], "/d1"));
    let ids2 = up2.accepted_ids();
    assert!(served_has(&up2.served(), ids2[0], "/c1"));
    up1.shutdown().await;
    up2.shutdown().await;
}

/// The per-service in-flight cap holds concurrent requests; the queued
/// waiter is served from the idle pool without a new upstream connection.
#[tokio::test]
async fn in_flight_cap_queues_and_reuses_idle_connection() {
    let upstream = NumberedUpstream::start().await;
    let limits = PoolLimits {
        per_service_in_flight: 4,
        per_service_queued: 4,
        ..PoolLimits::default()
    };
    let pool = UpstreamPool::new(single_dialer(&upstream), limits);
    let key = PoolKey::local("svc-a", upstream.addr_string());

    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(acquire_lease(&pool, key.clone()).await.expect("acquire"));
    }
    wait_for_accepts(&upstream, 4).await;
    assert_eq!(upstream.accept_count(), 4);

    let waiter_key = key.clone();
    let waiter_pool = Arc::clone(&pool);
    let waiter = tokio::spawn(async move { acquire_lease(&waiter_pool, waiter_key).await });

    assert!(
        wait_for_queued(&pool, &key, Duration::from_secs(2)).await,
        "waiter must queue while the in-flight cap is full"
    );
    wait_for_accepts(&upstream, 4).await;
    assert_eq!(upstream.accept_count(), 4, "a queued waiter must not dial");

    // Releasing one clean lease returns its connection to the idle set and
    // wakes the waiter, which reuses that same connection.
    let mut released = held.remove(0);
    released.mark_clean();
    drop(released);
    let mut waiter_lease = waiter.await.expect("waiter task").expect("queued acquire");
    write_get(waiter_lease.stream_mut(), "/waited").await;
    read_response(waiter_lease.stream_mut()).await;
    waiter_lease.mark_clean();
    drop(waiter_lease);

    assert_eq!(
        upstream.accept_count(),
        4,
        "the waiter must reuse, not dial"
    );
    let ids = upstream.accepted_ids();
    let served = upstream.served();
    assert!(
        served_has(&served, ids[0], "/waited"),
        "waiter must be served by the first connection: {served:?}"
    );
    upstream.shutdown().await;
}

/// A full in-flight budget plus a full wait queue fails fast as pool full,
/// which the caller maps to 503.
#[tokio::test]
async fn queue_full_maps_to_pool_full() {
    let upstream = NumberedUpstream::start().await;
    let limits = PoolLimits {
        per_service_in_flight: 2,
        per_service_queued: 2,
        wait_budget: Duration::from_secs(5),
        ..PoolLimits::default()
    };
    let pool = UpstreamPool::new(single_dialer(&upstream), limits);
    let key = PoolKey::local("svc-a", upstream.addr_string());

    let held_a = acquire_lease(&pool, key.clone()).await.expect("acquire");
    let held_b = acquire_lease(&pool, key.clone()).await.expect("acquire");
    let pool1 = Arc::clone(&pool);
    let key1 = key.clone();
    let waiter1 = tokio::spawn(async move { acquire_lease(&pool1, key1).await });
    assert!(wait_for_queued(&pool, &key, Duration::from_secs(2)).await);
    let pool2 = Arc::clone(&pool);
    let key2 = key.clone();
    let waiter2 = tokio::spawn(async move { acquire_lease(&pool2, key2).await });
    assert!(
        wait_until(Duration::from_secs(2), || key_stats(&pool, &key).queued
            == 2)
        .await,
        "both waiters must queue"
    );

    let error = acquire_lease(&pool, key.clone())
        .await
        .expect_err("third queued request must fail fast");
    assert!(matches!(error, AcquireError::PoolFull), "{error:?}");
    assert!(error.is_unavailable());
    assert_eq!(
        key_stats(&pool, &key).queued,
        2,
        "the rejected request must not consume a queue slot"
    );

    waiter1.abort();
    waiter2.abort();
    drop(held_a);
    drop(held_b);
    upstream.shutdown().await;
}

/// A queued request that never gets a slot within the wait budget fails as
/// a wait timeout, which the caller maps to 503.
#[tokio::test]
async fn wait_budget_expires_as_timeout() {
    let upstream = NumberedUpstream::start().await;
    let limits = PoolLimits {
        per_service_in_flight: 1,
        wait_budget: Duration::from_millis(80),
        ..PoolLimits::default()
    };
    let pool = UpstreamPool::new(single_dialer(&upstream), limits);
    let key = PoolKey::local("svc-a", upstream.addr_string());
    let held = acquire_lease(&pool, key.clone()).await.expect("acquire");

    let pool2 = Arc::clone(&pool);
    let key2 = key.clone();
    let started = Instant::now();
    let waiter = tokio::spawn(async move { acquire_lease(&pool2, key2).await });
    let error = waiter
        .await
        .expect("waiter task")
        .expect_err("must time out");
    let elapsed = started.elapsed();
    assert!(matches!(error, AcquireError::WaitTimeout), "{error:?}");
    assert!(error.is_unavailable());
    assert!(
        elapsed >= Duration::from_millis(60),
        "waiter must honor the wait budget, returned after {elapsed:?}"
    );
    drop(held);
    upstream.shutdown().await;
}

/// An idle connection past the idle horizon is discarded on the next take
/// and replaced by a fresh dial; the stale connection is closed.
#[tokio::test]
async fn idle_timeout_evicts_lazily_on_take() {
    let upstream = NumberedUpstream::start().await;
    let limits = PoolLimits {
        idle_timeout: Duration::from_millis(60),
        ..PoolLimits::default()
    };
    let pool = UpstreamPool::new(single_dialer(&upstream), limits);
    let key = PoolKey::local("svc-a", upstream.addr_string());

    let mut lease = acquire_lease(&pool, key.clone()).await.expect("acquire");
    write_get(lease.stream_mut(), "/first").await;
    read_response(lease.stream_mut()).await;
    lease.mark_clean();
    drop(lease);
    assert_eq!(upstream.accept_count(), 1);

    tokio::time::sleep(Duration::from_millis(120)).await;

    let mut lease = acquire_lease(&pool, key.clone())
        .await
        .expect("acquire after idle expiry");
    write_get(lease.stream_mut(), "/second").await;
    read_response(lease.stream_mut()).await;
    lease.mark_clean();
    drop(lease);

    assert_eq!(
        upstream.accept_count(),
        2,
        "an expired idle entry must not be reused"
    );
    let ids = upstream.accepted_ids();
    assert!(
        wait_until(Duration::from_secs(2), || upstream
            .closed_ids()
            .contains(&ids[0]))
        .await,
        "the expired idle connection must close: {:?}",
        upstream.closed_ids()
    );
    let served = upstream.served();
    assert!(served_has(&served, ids[1], "/second"), "{served:?}");
    upstream.shutdown().await;
}

/// The background reaper closes idle connections even when no request
/// arrives for the key.
#[tokio::test]
async fn reaper_closes_idle_without_traffic() {
    let upstream = NumberedUpstream::start().await;
    let limits = PoolLimits {
        idle_timeout: Duration::from_millis(60),
        ..PoolLimits::default()
    };
    let pool = UpstreamPool::new(single_dialer(&upstream), limits);
    let reaper = pool.spawn_reaper(Duration::from_millis(20));
    let key = PoolKey::local("svc-a", upstream.addr_string());

    let mut lease = acquire_lease(&pool, key.clone()).await.expect("acquire");
    write_get(lease.stream_mut(), "/first").await;
    read_response(lease.stream_mut()).await;
    lease.mark_clean();
    drop(lease);
    let ids = upstream.accepted_ids();

    assert!(
        wait_until(Duration::from_secs(2), || {
            pool_stats(&pool).idle_total == 0 && upstream.closed_ids().contains(&ids[0])
        })
        .await,
        "the reaper must clear and close idle connections: {:?}",
        upstream.closed_ids()
    );
    assert_eq!(upstream.accept_count(), 1, "no re-dial without a request");
    reaper.abort();
    upstream.shutdown().await;
}

/// An idle connection past the total-age horizon is evicted even when the
/// idle horizon is far away; in-flight requests are never age-killed.
#[tokio::test]
async fn lifetime_evicts_idle_entry() {
    let upstream = NumberedUpstream::start().await;
    let limits = PoolLimits {
        idle_timeout: Duration::from_secs(10),
        connection_lifetime: Duration::from_millis(60),
        ..PoolLimits::default()
    };
    let pool = UpstreamPool::new(single_dialer(&upstream), limits);
    let reaper = pool.spawn_reaper(Duration::from_millis(20));
    let key = PoolKey::local("svc-a", upstream.addr_string());

    let mut lease = acquire_lease(&pool, key.clone()).await.expect("acquire");
    write_get(lease.stream_mut(), "/first").await;
    read_response(lease.stream_mut()).await;
    lease.mark_clean();
    drop(lease);
    let ids = upstream.accepted_ids();

    assert!(
        wait_until(Duration::from_secs(2), || {
            pool_stats(&pool).idle_total == 0 && upstream.closed_ids().contains(&ids[0])
        })
        .await,
        "lifetime eviction must clear and close the idle entry: {:?}",
        upstream.closed_ids()
    );
    reaper.abort();
    upstream.shutdown().await;
}

/// When the per-key idle budget is exceeded, the oldest idle entry is
/// evicted first and the newest clean connections are kept.
#[tokio::test]
async fn oldest_idle_evicted_first_on_budget() {
    let upstream = NumberedUpstream::start().await;
    let pool = UpstreamPool::new(single_dialer(&upstream), PoolLimits::default());
    let key = PoolKey::local("svc-a", upstream.addr_string());

    // Three concurrent leases force three distinct connections.
    let first = acquire_lease(&pool, key.clone()).await.expect("acquire");
    let second = acquire_lease(&pool, key.clone()).await.expect("acquire");
    let third = acquire_lease(&pool, key.clone()).await.expect("acquire");
    wait_for_accepts(&upstream, 3).await;
    let ids = upstream.accepted_ids();
    assert_eq!(ids.len(), 3);

    let mut first = first;
    first.mark_clean();
    drop(first);
    let mut second = second;
    second.mark_clean();
    drop(second);
    let mut third = third;
    third.mark_clean();
    drop(third);

    assert!(
        wait_until(Duration::from_secs(2), || upstream
            .closed_ids()
            .contains(&ids[0]))
        .await,
        "the oldest idle entry must be evicted first: {:?}",
        upstream.closed_ids()
    );
    assert_eq!(key_stats(&pool, &key).idle, 2);

    // The next acquire reuses the oldest surviving idle connection.
    let mut lease = acquire_lease(&pool, key.clone()).await.expect("acquire");
    write_get(lease.stream_mut(), "/reused").await;
    read_response(lease.stream_mut()).await;
    lease.mark_clean();
    drop(lease);
    assert_eq!(
        upstream.accept_count(),
        3,
        "no new connection for the reuse"
    );
    assert!(
        served_has(&upstream.served(), ids[1], "/reused"),
        "must reuse the second connection: {:?}",
        upstream.served()
    );
    upstream.shutdown().await;
}

/// The global idle cap evicts the globally oldest idle connection across
/// keys.
#[tokio::test]
async fn global_idle_cap_evicts_oldest_across_keys() {
    let upstream = NumberedUpstream::start().await;
    let limits = PoolLimits {
        global_idle: 2,
        ..PoolLimits::default()
    };
    let pool = UpstreamPool::new(single_dialer(&upstream), limits);
    let key_a = PoolKey::local("svc-a", upstream.addr_string());
    let key_b = PoolKey::local("svc-b", upstream.addr_string());

    let first = acquire_lease(&pool, key_a.clone()).await.expect("acquire");
    let second = acquire_lease(&pool, key_b.clone()).await.expect("acquire");
    let third = acquire_lease(&pool, key_a.clone()).await.expect("acquire");
    wait_for_accepts(&upstream, 3).await;
    let ids = upstream.accepted_ids();
    assert_eq!(ids.len(), 3);

    let mut first = first;
    first.mark_clean();
    drop(first);
    let mut second = second;
    second.mark_clean();
    drop(second);
    // Releasing the third clean connection exceeds the global idle cap; the
    // globally oldest idle entry (the first connection) is evicted first.
    let mut third = third;
    third.mark_clean();
    drop(third);

    assert!(
        wait_until(Duration::from_secs(2), || upstream
            .closed_ids()
            .contains(&ids[0]))
        .await,
        "global idle cap must evict oldest idle first: {:?}",
        upstream.closed_ids()
    );
    assert_eq!(pool_stats(&pool).idle_total, 2);
    upstream.shutdown().await;
}

/// Service-change invalidation closes idle connections immediately, refuses
/// returns from in-flight leases, and fails subsequent acquires on the old
/// key instead of reusing it.
#[tokio::test]
async fn invalidate_entry_closes_idle_and_blocks_return() {
    let upstream = NumberedUpstream::start().await;
    let pool = UpstreamPool::new(single_dialer(&upstream), PoolLimits::default());
    let key = PoolKey::local("svc-a", upstream.addr_string());

    // Park one clean connection in the idle set.
    let mut lease = acquire_lease(&pool, key.clone()).await.expect("acquire");
    write_get(lease.stream_mut(), "/first").await;
    read_response(lease.stream_mut()).await;
    lease.mark_clean();
    drop(lease);
    let ids = upstream.accepted_ids();

    // Take the idle connection and hold it in flight.
    let mut held = acquire_lease(&pool, key.clone())
        .await
        .expect("acquire held");

    // Service removed/disabled: invalidate the entry.
    pool.invalidate_entry("svc-a");

    // The in-flight lease must not return to the invalidated pool.
    held.mark_clean();
    drop(held);
    assert!(
        wait_until(Duration::from_secs(2), || upstream
            .closed_ids()
            .contains(&ids[0]))
        .await,
        "an invalidated lease must close, not return: {:?}",
        upstream.closed_ids()
    );
    assert_eq!(pool_stats(&pool).idle_total, 0);

    // A later acquire on the old key fails instead of reusing it, both via
    // the pool-level invalid flag and via the caller validity closure.
    let error = acquire_lease(&pool, key.clone())
        .await
        .expect_err("invalidated key must not be reused");
    assert!(matches!(error, AcquireError::InvalidKey), "{error:?}");
    let valid = Arc::new(AtomicUsize::new(1));
    let error = pool
        .acquire(
            key.clone(),
            {
                let valid = Arc::clone(&valid);
                move || valid.load(Ordering::SeqCst) == 1
            },
            |_stream| false,
        )
        .await
        .expect_err("invalid validity must fail the acquire");
    assert!(matches!(error, AcquireError::InvalidKey), "{error:?}");
    assert_eq!(
        upstream.accept_count(),
        1,
        "invalidation must not trigger a dial"
    );
    upstream.shutdown().await;
}

/// A stale idle entry is discarded and the connection re-selected at most
/// once per acquire; a second stale entry exhausts the budget; fresh dials
/// are never stale-probed.
#[tokio::test]
async fn stale_reselect_budget() {
    // Case A: one stale idle entry, re-selected once into a fresh dial.
    let upstream = NumberedUpstream::start().await;
    let pool = UpstreamPool::new(single_dialer(&upstream), PoolLimits::default());
    let key = PoolKey::local("svc-a", upstream.addr_string());
    let stale_budget = Arc::new(AtomicUsize::new(1));

    let mut lease = acquire_lease(&pool, key.clone()).await.expect("acquire");
    write_get(lease.stream_mut(), "/first").await;
    read_response(lease.stream_mut()).await;
    lease.mark_clean();
    drop(lease);

    let mut lease = pool
        .acquire(key.clone(), || true, {
            let budget = Arc::clone(&stale_budget);
            move |_stream: &mut TcpStream| budget.fetch_sub(1, Ordering::SeqCst) > 0
        })
        .await
        .expect("re-select once into a fresh dial");
    write_get(lease.stream_mut(), "/second").await;
    read_response(lease.stream_mut()).await;
    lease.mark_clean();
    drop(lease);

    wait_for_accepts(&upstream, 2).await;
    let ids = upstream.accepted_ids();
    assert_eq!(upstream.accept_count(), 2, "one stale re-select dials once");
    assert!(
        wait_until(Duration::from_secs(2), || upstream
            .closed_ids()
            .contains(&ids[0]))
        .await,
        "the stale idle entry must close: {:?}",
        upstream.closed_ids()
    );
    assert!(served_has(&upstream.served(), ids[1], "/second"));

    // Case B: two stale idle entries exhaust the single re-selection; the
    // acquire fails without dialing and without leaking the slot.
    let pool_b = UpstreamPool::new(single_dialer(&upstream), PoolLimits::default());
    let first = acquire_lease(&pool_b, key.clone()).await.expect("acquire");
    let second = acquire_lease(&pool_b, key.clone()).await.expect("acquire");
    wait_for_accepts(&upstream, 4).await;
    let ids_b = upstream.accepted_ids();
    assert_eq!(ids_b.len(), 4);
    let mut first = first;
    first.mark_clean();
    drop(first);
    let mut second = second;
    second.mark_clean();
    drop(second);
    let stale_budget_b = Arc::new(AtomicUsize::new(2));
    let error = pool_b
        .acquire(key.clone(), || true, {
            let budget = Arc::clone(&stale_budget_b);
            move |_stream: &mut TcpStream| budget.fetch_sub(1, Ordering::SeqCst) > 0
        })
        .await
        .expect_err("second stale entry exhausts the budget");
    assert!(matches!(error, AcquireError::Stale), "{error:?}");
    assert!(
        wait_until(Duration::from_secs(2), || {
            let closed = upstream.closed_ids();
            closed.contains(&ids_b[2]) && closed.contains(&ids_b[3])
        })
        .await,
        "both stale entries must close: {:?}",
        upstream.closed_ids()
    );
    assert_eq!(pool_stats(&pool_b).in_flight_total, 0, "no leaked slot");
    assert_eq!(pool_stats(&pool_b).idle_total, 0);

    // Case C: fresh dials are never stale-probed even when every probe
    // would report stale.
    let pool_c = UpstreamPool::new(single_dialer(&upstream), PoolLimits::default());
    let always_stale = Arc::new(AtomicUsize::new(100));
    let mut lease = pool_c
        .acquire(key.clone(), || true, {
            let budget = Arc::clone(&always_stale);
            move |_stream: &mut TcpStream| budget.fetch_sub(1, Ordering::SeqCst) > 0
        })
        .await
        .expect("fresh dials are not stale-probed");
    write_get(lease.stream_mut(), "/fresh").await;
    read_response(lease.stream_mut()).await;
    lease.mark_clean();
    drop(lease);
    let mut lease = pool_c
        .acquire(key.clone(), || true, {
            let budget = Arc::clone(&always_stale);
            move |_stream: &mut TcpStream| budget.fetch_sub(1, Ordering::SeqCst) > 0
        })
        .await
        .expect("re-select into an unprobed fresh dial");
    write_get(lease.stream_mut(), "/fresh2").await;
    read_response(lease.stream_mut()).await;
    lease.mark_clean();
    drop(lease);
    wait_for_accepts(&upstream, 6).await;
    let ids_c = upstream.accepted_ids();
    assert_eq!(ids_c.len(), 6, "cases A-C dial six connections in total");
    assert!(served_has(&upstream.served(), ids_c[4], "/fresh"));
    assert!(served_has(&upstream.served(), ids_c[5], "/fresh2"));
    upstream.shutdown().await;
}

/// A transaction that was not confirmed clean never returns to the pool;
/// the next request gets a fresh connection and the truncated request is
/// not replayed.
#[tokio::test]
async fn dirty_release_closes_and_next_dials_fresh() {
    let upstream = NumberedUpstream::start().await;
    let pool = UpstreamPool::new(single_dialer(&upstream), PoolLimits::default());
    let key = PoolKey::local("svc-a", upstream.addr_string());

    let mut lease = acquire_lease(&pool, key.clone()).await.expect("acquire");
    write_get(lease.stream_mut(), "/truncated").await;
    // Read only part of the response, then drop without mark_clean: the
    // transaction is unconfirmed and the connection must close.
    let mut byte = [0u8; 1];
    lease
        .stream_mut()
        .read_exact(&mut byte)
        .await
        .expect("partial read");
    let ids = upstream.accepted_ids();
    drop(lease);

    assert!(
        wait_until(Duration::from_secs(2), || upstream
            .closed_ids()
            .contains(&ids[0]))
        .await,
        "an unconfirmed transaction must close the connection: {:?}",
        upstream.closed_ids()
    );

    let mut lease = acquire_lease(&pool, key.clone())
        .await
        .expect("fresh acquire");
    write_get(lease.stream_mut(), "/next").await;
    read_response(lease.stream_mut()).await;
    lease.mark_clean();
    drop(lease);

    assert_eq!(upstream.accept_count(), 2, "the next request dials fresh");
    let ids = upstream.accepted_ids();
    let served = upstream.served();
    assert_eq!(served.len(), 2, "the truncated request is not replayed");
    assert!(served_has(&served, ids[0], "/truncated"));
    assert!(served_has(&served, ids[1], "/next"));
    upstream.shutdown().await;
}

/// Stop at T0 closes idle connections, cancels queued waiters, refuses new
/// acquires, and makes later releases close instead of returning.
#[tokio::test]
async fn stop_closes_idle_cancels_queue_and_blocks_return() {
    let upstream = NumberedUpstream::start().await;
    let limits = PoolLimits {
        per_service_in_flight: 2,
        wait_budget: Duration::from_secs(5),
        ..PoolLimits::default()
    };
    let pool = UpstreamPool::new(single_dialer(&upstream), limits);
    let key_idle = PoolKey::local("svc-idle", upstream.addr_string());
    let key_busy = PoolKey::local("svc-busy", upstream.addr_string());

    // One idle connection on the idle key.
    let mut lease = acquire_lease(&pool, key_idle.clone())
        .await
        .expect("acquire");
    write_get(lease.stream_mut(), "/idle").await;
    read_response(lease.stream_mut()).await;
    lease.mark_clean();
    drop(lease);

    // Two in-flight leases on the busy key fill its cap; a waiter queues.
    let held_a = acquire_lease(&pool, key_busy.clone())
        .await
        .expect("acquire");
    let held_b = acquire_lease(&pool, key_busy.clone())
        .await
        .expect("acquire");
    let waiter_pool = Arc::clone(&pool);
    let waiter_key = key_busy.clone();
    let waiter = tokio::spawn(async move { acquire_lease(&waiter_pool, waiter_key).await });
    assert!(wait_for_queued(&pool, &key_busy, Duration::from_secs(2)).await);
    wait_for_accepts(&upstream, 3).await;
    let ids = upstream.accepted_ids();
    assert_eq!(ids.len(), 3);

    pool.stop();

    let error = waiter
        .await
        .expect("waiter task")
        .expect_err("waiter must be cancelled");
    assert!(matches!(error, AcquireError::Stopped), "{error:?}");
    assert!(
        wait_until(Duration::from_secs(2), || upstream
            .closed_ids()
            .contains(&ids[0]))
        .await,
        "stop must close idle connections immediately: {:?}",
        upstream.closed_ids()
    );

    // New acquires are refused after stop.
    let error = acquire_lease(&pool, key_idle.clone())
        .await
        .expect_err("stopped pool refuses acquires");
    assert!(matches!(error, AcquireError::Stopped), "{error:?}");

    // Leases released after stop close instead of returning to the pool.
    drop(held_a);
    drop(held_b);
    assert!(
        wait_until(Duration::from_secs(2), || {
            let closed = upstream.closed_ids();
            closed.contains(&ids[1]) && closed.contains(&ids[2])
        })
        .await,
        "post-stop releases must close: {:?}",
        upstream.closed_ids()
    );
    let stats = pool_stats(&pool);
    assert!(stats.stopped);
    assert_eq!(stats.idle_total, 0);
    assert_eq!(stats.in_flight_total, 0);
    assert_eq!(stats.queued_total, 0);
    upstream.shutdown().await;
}

/// Cancellation of a queued acquire releases its queue ticket exactly once
/// (mirroring the invocation budget ticket semantics).
#[tokio::test]
async fn cancelled_waiter_releases_queue_ticket() {
    let upstream = NumberedUpstream::start().await;
    let limits = PoolLimits {
        per_service_in_flight: 1,
        per_service_queued: 4,
        wait_budget: Duration::from_secs(5),
        ..PoolLimits::default()
    };
    let pool = UpstreamPool::new(single_dialer(&upstream), limits);
    let key = PoolKey::local("svc-a", upstream.addr_string());
    let held = acquire_lease(&pool, key.clone()).await.expect("acquire");

    let waiter_pool = Arc::clone(&pool);
    let waiter_key = key.clone();
    let waiter = tokio::spawn(async move { acquire_lease(&waiter_pool, waiter_key).await });
    assert!(wait_for_queued(&pool, &key, Duration::from_secs(2)).await);
    assert_eq!(key_stats(&pool, &key).queued, 1);

    waiter.abort();
    assert!(
        wait_until(Duration::from_secs(2), || key_stats(&pool, &key).queued
            == 0)
        .await,
        "cancelling the waiter must release the queue ticket"
    );
    assert_eq!(pool_stats(&pool).queued_total, 0);
    drop(held);
    upstream.shutdown().await;
}

/// The global in-flight cap is shared across keys: leases on different keys
/// saturate one node-wide budget and the next acquire waits and times out.
#[tokio::test]
async fn global_in_flight_cap_shared_across_keys() {
    let upstream = NumberedUpstream::start().await;
    let limits = PoolLimits {
        global_in_flight: 4,
        per_service_in_flight: 4,
        global_queued: 4,
        per_service_queued: 4,
        wait_budget: Duration::from_millis(80),
        ..PoolLimits::default()
    };
    let pool = UpstreamPool::new(single_dialer(&upstream), limits);
    let key_a = PoolKey::local("svc-a", upstream.addr_string());
    let key_b = PoolKey::local("svc-b", upstream.addr_string());

    let mut held = Vec::new();
    for index in 0..4 {
        let key = if index % 2 == 0 {
            key_a.clone()
        } else {
            key_b.clone()
        };
        held.push(acquire_lease(&pool, key).await.expect("acquire"));
    }
    wait_for_accepts(&upstream, 4).await;
    assert_eq!(upstream.accept_count(), 4);

    // Global budget exhausted: the next acquire on either key waits and
    // then times out (wait budget 80ms).
    let error = acquire_lease(&pool, key_a.clone())
        .await
        .expect_err("global cap must block a new key's acquire");
    assert!(matches!(error, AcquireError::WaitTimeout), "{error:?}");
    assert_eq!(
        upstream.accept_count(),
        4,
        "no dial while the global cap is full"
    );
    drop(held);
    upstream.shutdown().await;
}

/// A connection checked out and returned repeatedly must still age out measured
/// from its FIRST connect, not from the most recent release. Regression for the
/// review-reproduced bug where `release` overwrote the entry creation time, so
/// a hot connection never reached `connection_lifetime` and was reused forever.
#[tokio::test]
async fn reused_connection_ages_out_from_first_connect() {
    let upstream = NumberedUpstream::start().await;
    let limits = PoolLimits {
        idle_timeout: Duration::from_secs(10),
        connection_lifetime: Duration::from_millis(600),
        ..PoolLimits::default()
    };
    let pool = UpstreamPool::new(single_dialer(&upstream), limits);
    let key = PoolKey::local("svc-a", upstream.addr_string());

    // Reuse the same connection several times, each well inside the lifetime
    // budget measured from the first connect. The buggy code reset `created` on
    // every release, so this connection would never age out.
    for index in 0..4 {
        let mut lease = acquire_lease(&pool, key.clone()).await.expect("acquire");
        write_get(lease.stream_mut(), &format!("/reuse{index}")).await;
        read_response(lease.stream_mut()).await;
        lease.mark_clean();
        drop(lease);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Now past the lifetime budget measured from the first connect (but still
    // inside it measured from the last release, which is exactly the bug). The
    // next acquire must find the idle entry expired and dial a fresh one.
    tokio::time::sleep(Duration::from_millis(350)).await;
    let mut lease = acquire_lease(&pool, key.clone()).await.expect("acquire");
    write_get(lease.stream_mut(), "/after-life").await;
    read_response(lease.stream_mut()).await;
    lease.mark_clean();
    drop(lease);

    let ids = upstream.accepted_ids();
    assert_eq!(
        ids.len(),
        2,
        "connection older than connection_lifetime must be re-dialed, not reused; accepted={:?}",
        ids
    );
    upstream.shutdown().await;
}

/// Cancelling an acquire while it waits on the dialer must release the reserved
/// in-flight slot. Regression for the review-reproduced bug where a cancelled
/// dial leaked `in_flight_total` / `key.in_flight` forever (no RAII guard).
#[tokio::test]
async fn cancelled_dial_releases_in_flight_slot() {
    let upstream = NumberedUpstream::start().await;
    let started = Arc::new(AtomicBool::new(false));
    let started_for_dialer = Arc::clone(&started);
    let addr = upstream.addr;
    // Dialer that stalls before connecting so the acquire stays pending inside
    // the dialer future, opening the cancellation window under test.
    let dialer: UpstreamDialer<TcpStream> = Arc::new(move |_key: &PoolKey| {
        started_for_dialer.store(true, Ordering::SeqCst);
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(400)).await;
            TcpStream::connect(addr).await
        })
    });
    let pool = UpstreamPool::new(dialer, PoolLimits::default());
    let key = PoolKey::local("svc-a", upstream.addr_string());

    let pool_for_task = Arc::clone(&pool);
    let key_for_task = key.clone();
    let waiter = tokio::spawn(async move { acquire_lease(&pool_for_task, key_for_task).await });
    assert!(
        wait_until(Duration::from_secs(2), || started.load(Ordering::SeqCst)).await,
        "dialer must be invoked"
    );
    // Let the dialer future enter its stall, then cancel the pending acquire.
    tokio::time::sleep(Duration::from_millis(50)).await;
    waiter.abort();
    let _ = waiter.await;

    assert!(
        wait_until(Duration::from_secs(2), || {
            pool_stats(&pool).in_flight_total == 0 && key_stats(&pool, &key).in_flight == 0
        })
        .await,
        "cancelling a pending dial must release the reserved in-flight slot: {:?}",
        pool_stats(&pool)
    );
    upstream.shutdown().await;
}
