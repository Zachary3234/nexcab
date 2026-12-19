//! Integration tests for the loopback TCP listener lifecycle.
//!
//! The tests use real loopback sockets for binding, accepting and releasing
//! listeners, while allocation and forwarding are isolated test doubles:
//! `ToggleGate` stands in for the entry-side admission gate and `EchoSink`
//! stands in for the forwarding handoff. No production forwarding is wired.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener as StdTcpListener};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use nexcab_daemon::tcp::listener::{
    ActiveListener, BindFailureKind, ConnectionGate, ConnectionSink, InstallError, InstallOutcome,
    ListenerCounterSnapshot, ListenerRegistry, MappingKey, RemoveOutcome, bind_loopback,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const IO_TIMEOUT: Duration = Duration::from_secs(2);

/// Returns a port that is currently free on every loopback family the host
/// supports. Retries when the port happens to be occupied on one family.
fn free_loopback_port() -> u16 {
    for _ in 0..100 {
        let v4 = match StdTcpListener::bind(("127.0.0.1", 0)) {
            Ok(listener) => listener,
            Err(_) => continue,
        };
        let port = match v4.local_addr() {
            Ok(addr) => addr.port(),
            Err(_) => continue,
        };
        match StdTcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)) {
            Ok(v6) => {
                drop(v6);
                drop(v4);
                return port;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::Unsupported | std::io::ErrorKind::AddrNotAvailable
                ) =>
            {
                drop(v4);
                return port;
            }
            Err(_) => {
                drop(v4);
                continue;
            }
        }
    }
    panic!("no free loopback port available");
}

fn ipv6_loopback_supported() -> bool {
    match StdTcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)) {
        Ok(_) => true,
        Err(error) => !matches!(
            error.kind(),
            std::io::ErrorKind::Unsupported | std::io::ErrorKind::AddrNotAvailable
        ),
    }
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

/// Asserts that a connection is accepted at the TCP level and closed without
/// forwarding a single byte back to the client.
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
    registry: &ListenerRegistry,
    expected: impl Fn(&ListenerCounterSnapshot) -> bool,
) {
    for _ in 0..200 {
        if expected(&registry.counters()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    panic!("counter condition not reached: {:?}", registry.counters());
}

#[tokio::test]
async fn binds_loopback_only_and_serves_admitted_connections() {
    let port = free_loopback_port();
    let bound = bind_loopback(port).expect("bind loopback port");
    assert_eq!(bound.port(), port);
    let has_ipv6 = bound.has_ipv6();
    let local = bound.local_addrs().expect("local addresses");
    assert_eq!(
        local[0],
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
    );
    assert!(
        local.iter().all(|addr| addr.ip().is_loopback()),
        "listener must only bind loopback addresses: {local:?}"
    );
    assert_eq!(has_ipv6, ipv6_loopback_supported());

    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let registry = ListenerRegistry::new(gate);
    registry.attach_sink(sink.clone());
    let key = MappingKey::new("node-a", "webui-tcp");

    let outcome = registry
        .install(key.clone(), bound)
        .await
        .expect("install listener");
    assert_eq!(outcome, InstallOutcome::Started { port, has_ipv6 });
    assert_eq!(registry.active_port(&key), Some(port));
    assert_eq!(
        registry.active(),
        vec![ActiveListener {
            key: key.clone(),
            port,
            has_ipv6,
        }]
    );

    let echoed = echo_roundtrip(port, b"ping-loopback").await;
    assert_eq!(echoed, b"ping-loopback");
    assert_eq!(sink.admitted(), 1);
    let counters = registry.counters();
    assert_eq!(counters.accepted, 1);
    assert_eq!(counters.admitted, 1);
    assert_eq!(counters.rejected, 0);

    if has_ipv6 {
        let mut stream = tokio::time::timeout(
            IO_TIMEOUT,
            TcpStream::connect(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)),
        )
        .await
        .expect("IPv6 connect timed out")
        .expect("IPv6 loopback connect must succeed");
        stream.write_all(b"v6").await.expect("IPv6 write");
        let mut buffer = [0u8; 2];
        tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut buffer))
            .await
            .expect("IPv6 echo timed out")
            .expect("IPv6 echo read");
        assert_eq!(&buffer, b"v6");
    }

    assert_eq!(registry.shutdown().await, 1);
}

#[tokio::test]
async fn occupied_port_reports_unavailable_and_recovers_after_release() {
    let blocker = StdTcpListener::bind(("127.0.0.1", 0)).expect("blocker bind");
    let port = blocker.local_addr().expect("blocker address").port();
    let failure = bind_loopback(port).expect_err("occupied candidate must not produce a handle");
    assert_eq!(failure.port, port);
    assert!(
        matches!(
            failure.kind,
            BindFailureKind::Ipv4Unavailable { kind } if kind == std::io::ErrorKind::AddrInUse
        ),
        "unexpected failure: {failure:?}"
    );
    assert!(
        StdTcpListener::bind(("127.0.0.1", port)).is_err(),
        "the occupying socket must be untouched"
    );

    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let registry = ListenerRegistry::new(gate);
    registry.attach_sink(sink.clone());
    let other_key = MappingKey::new("node-a", "other-entry");
    let other_port = free_loopback_port();
    let other_bound = bind_loopback(other_port).expect("bind other port");
    registry
        .install(other_key.clone(), other_bound)
        .await
        .expect("install other listener");

    drop(blocker);
    let recovered = bind_loopback(port).expect("released port must bind");
    let key = MappingKey::new("node-a", "webui-tcp");
    registry
        .install(key.clone(), recovered)
        .await
        .expect("install recovered listener");
    assert_eq!(registry.active_port(&key), Some(port));
    assert_eq!(registry.active_port(&other_key), Some(other_port));
    assert_eq!(echo_roundtrip(port, b"recovered").await, b"recovered");

    // A handle dropped before installation releases its port immediately and
    // is never registered.
    let aborted_port = free_loopback_port();
    let aborted = bind_loopback(aborted_port).expect("bind aborted candidate");
    aborted.release();
    let probe = bind_loopback(aborted_port).expect("dropped handle must release the port");
    probe.release();
    let aborted_key = MappingKey::new("node-a", "never-installed");
    assert_eq!(registry.active_port(&aborted_key), None);

    assert_eq!(registry.shutdown().await, 2);
}

#[tokio::test]
async fn offline_gate_closes_connections_without_forwarding() {
    let port = free_loopback_port();
    let gate = ToggleGate::new(false);
    let sink = EchoSink::new();
    let registry = ListenerRegistry::new(gate.clone());
    registry.attach_sink(sink.clone());
    let key = MappingKey::new("node-a", "webui-tcp");
    registry
        .install(
            key.clone(),
            bind_loopback(port).expect("bind loopback port"),
        )
        .await
        .expect("install listener");

    expect_closed_without_data(port).await;
    wait_for_counter(&registry, |counters| counters.rejected == 1).await;
    let counters = registry.counters();
    assert_eq!(counters.accepted, 1);
    assert_eq!(counters.rejected, 1);
    assert_eq!(counters.admitted, 0);
    assert_eq!(
        sink.admitted(),
        0,
        "an offline gate must never hand a connection to the forwarding sink"
    );

    gate.set_online(true);
    assert_eq!(echo_roundtrip(port, b"online").await, b"online");
    assert_eq!(sink.admitted(), 1);

    gate.set_online(false);
    expect_closed_without_data(port).await;
    wait_for_counter(&registry, |counters| counters.rejected == 2).await;
    assert_eq!(sink.admitted(), 1);

    assert_eq!(registry.shutdown().await, 1);
}

#[tokio::test]
async fn admitted_connection_without_sink_is_closed() {
    let port = free_loopback_port();
    let gate = ToggleGate::new(true);
    let registry = ListenerRegistry::new(gate);
    let key = MappingKey::new("node-a", "webui-tcp");
    registry
        .install(
            key.clone(),
            bind_loopback(port).expect("bind loopback port"),
        )
        .await
        .expect("install listener");

    expect_closed_without_data(port).await;
    wait_for_counter(&registry, |counters| counters.unhandled == 1).await;
    let counters = registry.counters();
    assert_eq!(counters.accepted, 1);
    assert_eq!(counters.unhandled, 1);
    assert_eq!(counters.admitted, 0);
    assert_eq!(counters.rejected, 0);

    let sink = EchoSink::new();
    registry.attach_sink(sink.clone());
    assert_eq!(echo_roundtrip(port, b"attached").await, b"attached");
    assert_eq!(sink.admitted(), 1);

    registry.detach_sink();
    expect_closed_without_data(port).await;
    wait_for_counter(&registry, |counters| counters.unhandled == 2).await;

    assert_eq!(registry.shutdown().await, 1);
}

#[tokio::test]
async fn duplicate_add_remove_cycles_release_ports_and_isolate_keys() {
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let registry = ListenerRegistry::new(gate);
    registry.attach_sink(sink.clone());
    let key_a = MappingKey::new("node-a", "webui-tcp");
    let key_b = MappingKey::new("node-b", "webui-tcp");
    assert_ne!(
        key_a, key_b,
        "same entry id on different sources is isolated"
    );

    let port_a = free_loopback_port();
    let port_b = free_loopback_port();
    registry
        .install(key_a.clone(), bind_loopback(port_a).expect("bind A"))
        .await
        .expect("install A");
    registry
        .install(key_b.clone(), bind_loopback(port_b).expect("bind B"))
        .await
        .expect("install B");
    assert_eq!(registry.active_port(&key_a), Some(port_a));
    assert_eq!(registry.active_port(&key_b), Some(port_b));
    assert_eq!(registry.active().len(), 2);
    assert_eq!(echo_roundtrip(port_a, b"a").await, b"a");
    assert_eq!(echo_roundtrip(port_b, b"b").await, b"b");

    for _ in 0..3 {
        assert_eq!(
            registry.remove(&key_a).await,
            RemoveOutcome::Removed { port: port_a }
        );
        assert_eq!(registry.remove(&key_a).await, RemoveOutcome::Absent);
        assert_eq!(registry.active_port(&key_a), None);
        // The removed port is released before remove returns.
        let rebound = bind_loopback(port_a).expect("removed port must bind immediately");
        rebound.release();
        // The sibling key keeps serving untouched.
        assert_eq!(registry.active_port(&key_b), Some(port_b));
        assert_eq!(echo_roundtrip(port_b, b"still-b").await, b"still-b");

        registry
            .install(key_a.clone(), bind_loopback(port_a).expect("rebind A"))
            .await
            .expect("reinstall A");
        assert_eq!(registry.active_port(&key_a), Some(port_a));
        assert_eq!(echo_roundtrip(port_a, b"a-again").await, b"a-again");
    }

    assert_eq!(registry.shutdown().await, 2);
    // Every installed port is released after shutdown.
    for port in [port_a, port_b] {
        let rebound = bind_loopback(port).expect("port must be released by shutdown");
        rebound.release();
    }
}

#[tokio::test]
async fn replacing_same_key_port_swaps_listeners_and_releases_old_port() {
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let registry = ListenerRegistry::new(gate);
    registry.attach_sink(sink.clone());
    let key = MappingKey::new("node-a", "webui-tcp");

    let first_port = free_loopback_port();
    registry
        .install(
            key.clone(),
            bind_loopback(first_port).expect("bind first port"),
        )
        .await
        .expect("install first listener");
    assert_eq!(echo_roundtrip(first_port, b"first").await, b"first");

    let second_port = free_loopback_port();
    let second_bound = bind_loopback(second_port).expect("bind second port");
    let second_has_ipv6 = second_bound.has_ipv6();
    let outcome = registry
        .install(key.clone(), second_bound)
        .await
        .expect("replace listener");
    assert_eq!(
        outcome,
        InstallOutcome::Replaced {
            previous_port: first_port,
            port: second_port,
            has_ipv6: second_has_ipv6,
        }
    );
    assert_eq!(registry.active_port(&key), Some(second_port));
    assert_eq!(registry.active().len(), 1);
    // The previous port is released when the replacement returns.
    let rebound = bind_loopback(first_port).expect("old port must be released");
    rebound.release();
    assert!(
        TcpStream::connect(("127.0.0.1", first_port)).await.is_err(),
        "the previous listener must no longer accept connections"
    );
    assert_eq!(echo_roundtrip(second_port, b"second").await, b"second");
    assert_eq!(sink.admitted(), 2);

    let other_key = MappingKey::new("node-b", "webui-tcp");
    let other_port = free_loopback_port();
    let other_outcome = registry
        .install(
            other_key.clone(),
            bind_loopback(other_port).expect("bind other port"),
        )
        .await
        .expect("install other key");
    assert!(matches!(other_outcome, InstallOutcome::Started { .. }));
    assert_eq!(registry.active().len(), 2);
    assert_eq!(registry.active_port(&other_key), Some(other_port));
    assert_ne!(other_port, second_port);

    assert_eq!(registry.shutdown().await, 2);
}

#[tokio::test]
async fn same_port_cannot_be_bound_twice_and_first_listener_stays_healthy() {
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let registry = ListenerRegistry::new(gate);
    registry.attach_sink(sink.clone());
    let key_a = MappingKey::new("node-a", "webui-tcp");
    let key_b = MappingKey::new("node-b", "webui-tcp");
    let port = free_loopback_port();
    registry
        .install(key_a.clone(), bind_loopback(port).expect("bind A"))
        .await
        .expect("install A");

    let failure = bind_loopback(port)
        .expect_err("the OS must refuse a second bind on the same loopback port");
    assert!(
        matches!(
            failure.kind,
            BindFailureKind::Ipv4Unavailable { kind } if kind == std::io::ErrorKind::AddrInUse
        ),
        "unexpected failure: {failure:?}"
    );
    assert_eq!(registry.active_port(&key_a), Some(port));
    assert_eq!(registry.active_port(&key_b), None);
    assert_eq!(echo_roundtrip(port, b"still-a").await, b"still-a");
    assert_eq!(registry.shutdown().await, 1);
}

#[tokio::test]
async fn shutdown_closes_all_listeners_and_rejects_new_installs() {
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let registry = ListenerRegistry::new(gate);
    registry.attach_sink(sink);
    let key_a = MappingKey::new("node-a", "webui-tcp");
    let key_b = MappingKey::new("node-a", "db-tcp");
    let port_a = free_loopback_port();
    let port_b = free_loopback_port();
    registry
        .install(key_a.clone(), bind_loopback(port_a).expect("bind A"))
        .await
        .expect("install A");
    registry
        .install(key_b.clone(), bind_loopback(port_b).expect("bind B"))
        .await
        .expect("install B");

    assert_eq!(registry.shutdown().await, 2);
    assert!(registry.is_closed());
    assert!(registry.active().is_empty());
    assert_eq!(registry.remove(&key_a).await, RemoveOutcome::Absent);
    for port in [port_a, port_b] {
        let rebound = bind_loopback(port).expect("port must be released by shutdown");
        rebound.release();
    }
    assert_eq!(registry.shutdown().await, 0);

    let late_port = free_loopback_port();
    let error = registry
        .install(
            key_a.clone(),
            bind_loopback(late_port).expect("bind late listener"),
        )
        .await
        .expect_err("install after shutdown must fail");
    assert_eq!(error, InstallError::Closed);
    let rebound = bind_loopback(late_port).expect("rejected handle must be closed");
    rebound.release();
}

#[tokio::test]
async fn ipv6_conflict_with_real_socket_marks_port_unavailable_when_supported() {
    if !ipv6_loopback_supported() {
        return;
    }
    // Find a port free on IPv4 but occupied on IPv6 loopback.
    let mut candidate = None;
    for _ in 0..100 {
        let v4 = StdTcpListener::bind(("127.0.0.1", 0)).expect("v4 probe");
        let port = v4.local_addr().expect("v4 probe address").port();
        match StdTcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port)) {
            Ok(v6) => {
                drop(v4);
                candidate = Some((port, v6));
                break;
            }
            Err(_) => continue,
        }
    }
    let (port, blocker_v6) = candidate.expect("a dual-free port must exist");
    let failure = bind_loopback(port).expect_err("IPv6 conflict must fail the candidate");
    assert_eq!(
        failure.kind,
        BindFailureKind::Ipv6InUse {
            kind: std::io::ErrorKind::AddrInUse
        }
    );
    let reclaimed = StdTcpListener::bind(("127.0.0.1", port))
        .expect("IPv4 socket must be closed after the IPv6 conflict");
    drop(reclaimed);
    drop(blocker_v6);
    let bound = bind_loopback(port).expect("released port must bind on both families");
    assert!(bound.has_ipv6());
    bound.release();
}

#[tokio::test]
async fn panicking_gate_is_denied_without_killing_the_listener() {
    struct PanickingGate {
        panic: AtomicBool,
    }

    impl ConnectionGate for PanickingGate {
        fn admit(&self, _key: &MappingKey) -> bool {
            if self.panic.load(Ordering::SeqCst) {
                panic!("gate failure injection");
            }
            true
        }
    }

    let port = free_loopback_port();
    let gate = Arc::new(PanickingGate {
        panic: AtomicBool::new(true),
    });
    let sink = EchoSink::new();
    let registry = ListenerRegistry::new(gate.clone());
    registry.attach_sink(sink.clone());
    let key = MappingKey::new("node-a", "webui-tcp");
    registry
        .install(
            key.clone(),
            bind_loopback(port).expect("bind loopback port"),
        )
        .await
        .expect("install listener");

    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    expect_closed_without_data(port).await;
    wait_for_counter(&registry, |counters| counters.rejected == 1).await;
    gate.panic.store(false, Ordering::SeqCst);
    let echoed = echo_roundtrip(port, b"survived").await;
    std::panic::set_hook(previous_hook);
    assert_eq!(echoed, b"survived");
    assert_eq!(sink.admitted(), 1);
    assert_eq!(registry.counters().rejected, 1);
    assert_eq!(registry.shutdown().await, 1);
}

/// Returns two distinct loopback ports free on every supported family.
fn free_loopback_pair() -> (u16, u16) {
    let check_v6 = ipv6_loopback_supported();
    for _ in 0..200 {
        let first = match StdTcpListener::bind(("127.0.0.1", 0)) {
            Ok(listener) => listener,
            Err(_) => continue,
        };
        let second = match StdTcpListener::bind(("127.0.0.1", 0)) {
            Ok(listener) => listener,
            Err(_) => continue,
        };
        let p0 = match first.local_addr() {
            Ok(addr) => addr.port(),
            Err(_) => continue,
        };
        let p1 = match second.local_addr() {
            Ok(addr) => addr.port(),
            Err(_) => continue,
        };
        if p0 == p1 {
            continue;
        }
        if check_v6 {
            let v6a = StdTcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), p0));
            let v6b = StdTcpListener::bind(SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), p1));
            if v6a.is_err() || v6b.is_err() {
                continue;
            }
        }
        return (p0, p1);
    }
    panic!("no free loopback port pair available");
}

#[tokio::test]
async fn cancelled_shutdown_leaves_no_unattended_tasks_and_repeated_shutdown_waits() {
    use std::future::Future;
    let (p0, p1) = free_loopback_pair();
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let registry = ListenerRegistry::new(gate);
    registry.attach_sink(sink.clone());
    let key_a = MappingKey::new("node-a", "alpha");
    let key_b = MappingKey::new("node-b", "beta");
    registry
        .install(key_a.clone(), bind_loopback(p0).expect("bind a"))
        .await
        .expect("install a");
    registry
        .install(key_b.clone(), bind_loopback(p1).expect("bind b"))
        .await
        .expect("install b");
    assert_eq!(echo_roundtrip(p0, b"a").await, b"a");
    assert_eq!(echo_roundtrip(p1, b"b").await, b"b");

    {
        let mut shutdown = Box::pin(registry.shutdown());
        std::future::poll_fn(|cx| {
            assert!(
                shutdown.as_mut().poll(cx).is_pending(),
                "first shutdown poll must be pending while aborted tasks finish"
            );
            std::task::Poll::Ready(())
        })
        .await;
    }
    // The cancelled call aborted both keys and left no active entries.
    assert!(registry.is_closed());
    assert!(registry.active().is_empty());

    // A repeated shutdown waits for every aborted task of both keys.
    assert_eq!(registry.shutdown().await, 0);
    // Both ports refuse connections and are immediately rebindable, without
    // an intervening yield.
    for port in [p0, p1] {
        assert!(
            TcpStream::connect(("127.0.0.1", port)).await.is_err(),
            "port {port} must refuse connections after shutdown completes"
        );
        let probe = bind_loopback(port).expect("port must be released when shutdown returns");
        probe.release();
    }
    assert_eq!(registry.shutdown().await, 0);
}

#[tokio::test]
async fn dropping_registry_after_cancelled_shutdown_releases_every_listener() {
    use std::future::Future;
    let (p0, p1) = free_loopback_pair();
    let registry = ListenerRegistry::new(ToggleGate::new(true));
    registry
        .install(
            MappingKey::new("node-a", "alpha"),
            bind_loopback(p0).expect("bind a"),
        )
        .await
        .expect("install a");
    registry
        .install(
            MappingKey::new("node-b", "beta"),
            bind_loopback(p1).expect("bind b"),
        )
        .await
        .expect("install b");
    {
        let mut shutdown = Box::pin(registry.shutdown());
        std::future::poll_fn(|cx| {
            assert!(shutdown.as_mut().poll(cx).is_pending());
            std::task::Poll::Ready(())
        })
        .await;
    }
    drop(registry);
    tokio::task::yield_now().await;
    for port in [p0, p1] {
        let probe = bind_loopback(port).expect("drop must not leave an unattended listener");
        probe.release();
    }
}

#[tokio::test]
async fn cancelled_remove_is_completed_by_repeat_remove_and_releases_port() {
    use std::future::Future;
    let (p0, p1) = free_loopback_pair();
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let registry = ListenerRegistry::new(gate);
    registry.attach_sink(sink.clone());
    let key_a = MappingKey::new("node-a", "alpha");
    let key_b = MappingKey::new("node-b", "beta");
    registry
        .install(key_a.clone(), bind_loopback(p0).expect("bind a"))
        .await
        .expect("install a");
    registry
        .install(key_b.clone(), bind_loopback(p1).expect("bind b"))
        .await
        .expect("install b");

    {
        let mut removal = Box::pin(registry.remove(&key_a));
        std::future::poll_fn(|cx| {
            assert!(
                removal.as_mut().poll(cx).is_pending(),
                "first remove poll must be pending while the aborted task finishes"
            );
            std::task::Poll::Ready(())
        })
        .await;
    }
    assert_eq!(registry.active_port(&key_a), None);
    assert_eq!(registry.active_port(&key_b), Some(p1));

    // Repeating the removal awaits the cancelled stop and reports the port.
    assert_eq!(
        registry.remove(&key_a).await,
        RemoveOutcome::Removed { port: p0 }
    );
    assert!(
        TcpStream::connect(("127.0.0.1", p0)).await.is_err(),
        "removed listener must refuse connections"
    );
    let probe = bind_loopback(p0).expect("repeat remove must release the port before returning");
    probe.release();
    assert_eq!(echo_roundtrip(p1, b"b-alive").await, b"b-alive");
    assert_eq!(registry.shutdown().await, 1);
}

#[tokio::test]
async fn begin_remove_aborts_without_waiting_and_remove_awaits_tracked_stop() {
    let (p0, p1) = free_loopback_pair();
    let gate = ToggleGate::new(true);
    let sink = EchoSink::new();
    let registry = ListenerRegistry::new(gate);
    registry.attach_sink(sink.clone());
    let key_a = MappingKey::new("node-a", "alpha");
    let key_b = MappingKey::new("node-b", "beta");
    registry
        .install(key_a.clone(), bind_loopback(p0).expect("bind a"))
        .await
        .expect("install a");
    registry
        .install(key_b.clone(), bind_loopback(p1).expect("bind b"))
        .await
        .expect("install b");

    assert!(registry.begin_remove(&key_a));
    assert!(
        registry.begin_remove(&key_a),
        "repeated begin_remove is idempotent"
    );
    assert!(!registry.begin_remove(&MappingKey::new("node-x", "absent")));
    assert_eq!(registry.active_port(&key_a), None);
    assert_eq!(registry.active_port(&key_b), Some(p1));

    assert_eq!(
        registry.remove(&key_a).await,
        RemoveOutcome::Removed { port: p0 }
    );
    assert!(TcpStream::connect(("127.0.0.1", p0)).await.is_err());
    let probe = bind_loopback(p0).expect("port is free after remove awaits the stop");
    probe.release();
    assert_eq!(echo_roundtrip(p1, b"b-alive").await, b"b-alive");
    assert_eq!(registry.shutdown().await, 1);
}
