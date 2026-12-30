//! Unit tests for TCP forwarding admission, deadlines, budgets and copying.

use std::fs;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use nexcab_protocol::message::{NodeMessage, ServiceRejectCode, TcpOpen, TcpReject};
use nexcab_protocol::version::ProtocolVersion;
use rusqlite::{Connection, params};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, watch};
use tokio::time::Instant;

use crate::directory_sync::DirectorySyncCoordinator;
use crate::services::ServiceRegistry;
use crate::session::{NegotiatedSession, read_node_message};

use super::copy::{
    ChannelSide, PeerCloseKind, PeerClosedSignal, copy_bidirectional_guarded,
    owner_close_is_graceful,
};
use super::{
    CopyOutcome, DEFAULT_TCP_BUFFER_BYTES, EntryDenial, EntryOutcome, MAX_ENTRY_REJECTION_RECORDS,
    TcpCoordinator, TcpLimits,
};
use super::{DialFuture, UpstreamDialer};

const OWNER_ID: &str = "9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f";
const PEER_ID: &str = "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1";
const GRANT: &str = "c7d8e9f00123456789abcdef0123456789abcdef0123456789abcdef01234567";
const OTHER_GRANT: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

#[tokio::test]
async fn completion_marker_pending_is_cancelled() {
    let (tx, mut rx) = watch::channel(false);
    let mut peer = PeerClosedSignal::never();
    let future =
        super::entry::wait_completion_marker(std::future::pending::<()>(), &mut rx, &mut peer);
    tokio::pin!(future);
    std::future::poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    tx.send_replace(true);
    let result = tokio::time::timeout(Duration::from_secs(1), future)
        .await
        .expect("cancel wakes marker");
    assert_eq!(result, None);
}

#[tokio::test]
async fn completion_marker_pending_is_stopped_by_peer_close() {
    let (_tx, mut rx) = watch::channel(false);
    let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();
    let mut peer = PeerClosedSignal::from_future(
        PeerCloseKind::WithoutPeerEof,
        Box::pin(async {
            let _ = close_rx.await;
        }),
    );
    let future =
        super::entry::wait_completion_marker(std::future::pending::<()>(), &mut rx, &mut peer);
    tokio::pin!(future);
    std::future::poll_fn(|cx| {
        assert!(future.as_mut().poll(cx).is_pending());
        Poll::Ready(())
    })
    .await;
    close_tx.send(()).expect("peer watcher alive");
    let result = tokio::time::timeout(Duration::from_secs(1), future)
        .await
        .expect("peer close wakes marker");
    assert_eq!(result, None);
}

#[tokio::test]
async fn session_close_cancels_only_matching_owner_leases() {
    let fixture = OwnerFixture::new(TcpLimits::default());
    let mut receivers = Vec::new();
    for (id, peer, generation) in [(1, "peer", 7), (2, "peer", 8), (3, "other", 7)] {
        let (cancel, rx) = watch::channel(false);
        fixture.coord.leases.lock().unwrap().insert(
            id,
            super::LeaseRecord {
                peer: peer.into(),
                grant_id: "grant".into(),
                epoch: 1,
                entry_id: "entry".into(),
                generation,
                cancel,
                grace: Arc::new(std::sync::Mutex::new(None)),
            },
        );
        receivers.push(rx);
    }
    fixture.coord.on_session_closed("peer", 7);
    assert!(*receivers[0].borrow());
    assert!(!*receivers[1].borrow());
    assert!(!*receivers[2].borrow());
}

fn negotiated(protocol: ProtocolVersion, tcp_version: Option<u32>) -> NegotiatedSession {
    let mut capabilities: nexcab_protocol::version::NegotiatedCapabilities =
        nexcab_protocol::version::NegotiatedCapabilities::new();
    if let Some(version) = tcp_version {
        capabilities.insert("tcp".to_owned(), version);
        capabilities.insert("tcp.complete".to_owned(), 1);
    }
    NegotiatedSession {
        protocol,
        capabilities,
    }
}

fn negotiated_without_completion(protocol: ProtocolVersion, tcp_version: u32) -> NegotiatedSession {
    let mut capabilities: nexcab_protocol::version::NegotiatedCapabilities =
        nexcab_protocol::version::NegotiatedCapabilities::new();
    capabilities.insert("tcp".to_owned(), tcp_version);
    NegotiatedSession {
        protocol,
        capabilities,
    }
}

fn ready_tcp() -> NegotiatedSession {
    negotiated(ProtocolVersion::new(1, 0), Some(1))
}

struct OwnerFixture {
    _temp: tempfile::TempDir,
    db: PathBuf,
    registry: Arc<ServiceRegistry>,
    coord: Arc<TcpCoordinator>,
}

impl OwnerFixture {
    fn new(limits: TcpLimits) -> Self {
        Self::with_dialer(limits, None)
    }

    fn with_dialer(limits: TcpLimits, dialer: Option<Arc<dyn UpstreamDialer>>) -> Self {
        let temp = tempfile::tempdir().expect("temp");
        let db = temp.path().join("owner.sqlite");
        let services = temp.path().join("services");
        fs::create_dir(&services).expect("services dir");
        let (registry, _changes) = ServiceRegistry::open(&services, 8).expect("registry");
        let registry = Arc::new(registry);
        crate::storage::create_database(&db, OWNER_ID).expect("create database");
        let directory = Arc::new(DirectorySyncCoordinator::open(&db, OWNER_ID).expect("directory"));
        let coord = match dialer {
            Some(dialer) => Arc::new(TcpCoordinator::with_dialer(
                OWNER_ID.to_owned(),
                Arc::clone(&directory),
                Arc::clone(&registry),
                limits,
                dialer,
            )),
            None => Arc::new(TcpCoordinator::with_limits(
                OWNER_ID.to_owned(),
                Arc::clone(&directory),
                Arc::clone(&registry),
                limits,
            )),
        };
        Self {
            _temp: temp,
            db,
            registry,
            coord,
        }
    }

    fn set_inbound_grant(&self, peer: &str, grant_id: &str) {
        set_relation(&self.db, peer, "inbound", grant_id);
    }

    fn add_tcp_group(&self, group: &str, entry_id: &str, upstream_port: u16) {
        self.registry
            .add_group(group, &tcp_group_toml(entry_id, "shared", upstream_port))
            .expect("add group");
    }
}

fn tcp_group_toml(entry_id: &str, visibility: &str, upstream_port: u16) -> String {
    format!(
        "name = \"Group\"\nvisibility = \"shared\"\n[[entries]]\nid = \"{entry_id}\"\nendpoint_type = \"tcp_port\"\nvisibility = \"{visibility}\"\nupstream = \"127.0.0.1:{upstream_port}\"\n"
    )
}

fn http_group_toml(entry_id: &str, endpoint: &str) -> String {
    format!(
        "name = \"Group\"\nvisibility = \"shared\"\n[[entries]]\nid = \"{entry_id}\"\nendpoint_type = \"http_path\"\nendpoint = \"{endpoint}\"\nupstream = \"127.0.0.1:9\"\n"
    )
}

fn set_relation(path: &Path, peer: &str, direction: &str, grant_id: &str) {
    let connection = Connection::open(path).expect("open db");
    connection
        .execute(
            "INSERT INTO relations (peer, direction, state, epoch, grant_id, operation_id) \
             VALUES (?1, ?2, 'active', 1, ?3, 'op-tcp-test') \
             ON CONFLICT(peer, direction) DO UPDATE SET state = 'active', grant_id = excluded.grant_id, epoch = 1",
            params![peer, direction, grant_id],
        )
        .expect("upsert relation");
}

/// Counting loopback upstream: accepts connections and echoes bytes back.
struct EchoUpstream {
    addr: SocketAddr,
    accepts: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl EchoUpstream {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepts);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buffer = vec![0u8; 4096];
                    loop {
                        match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => break,
                            Ok(read) => {
                                if stream.write_all(&buffer[..read]).await.is_err() {
                                    break;
                                }
                            }
                        }
                    }
                });
            }
        });
        Self {
            addr,
            accepts,
            task,
        }
    }

    fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }
}

impl Drop for EchoUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Upstream that accepts, records the EOF after a half-close and replies.
struct HalfCloseUpstream {
    addr: SocketAddr,
    accepts: Arc<AtomicUsize>,
    task: tokio::task::JoinHandle<()>,
}

impl HalfCloseUpstream {
    async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let accepts = Arc::new(AtomicUsize::new(0));
        let counter = Arc::clone(&accepts);
        let task = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await else {
                    break;
                };
                counter.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    // Read until the peer half-closes (EOF), then reply once
                    // and close.
                    let mut received = Vec::new();
                    let mut buffer = [0u8; 1024];
                    loop {
                        match stream.read(&mut buffer).await {
                            Ok(0) => break,
                            Ok(read) => received.extend_from_slice(&buffer[..read]),
                            Err(_) => return,
                        }
                    }
                    let reply = format!("done:{}", String::from_utf8_lossy(&received));
                    let _ = stream.write_all(reply.as_bytes()).await;
                    let _ = stream.shutdown().await;
                });
            }
        });
        Self {
            addr,
            accepts,
            task,
        }
    }

    fn accepts(&self) -> usize {
        self.accepts.load(Ordering::SeqCst)
    }
}

impl Drop for HalfCloseUpstream {
    fn drop(&mut self) {
        self.task.abort();
    }
}

/// Dialer that blocks until the test releases a permit, then connects.
struct GatedDialer {
    gate: Arc<Semaphore>,
    attempts: Arc<AtomicUsize>,
}

impl UpstreamDialer for GatedDialer {
    fn dial(&self, addr: SocketAddr) -> DialFuture {
        let gate = Arc::clone(&self.gate);
        let attempts = Arc::clone(&self.attempts);
        Box::pin(async move {
            attempts.fetch_add(1, Ordering::SeqCst);
            let _permit = gate
                .acquire()
                .await
                .map_err(|_| io::Error::other("gate closed"))?;
            TcpStream::connect(addr).await
        })
    }
}

struct ImmediateFailDialer;

impl UpstreamDialer for ImmediateFailDialer {
    fn dial(&self, _addr: SocketAddr) -> DialFuture {
        Box::pin(async { Err(io::Error::new(io::ErrorKind::ConnectionRefused, "refused")) })
    }
}

/// Dialer that never completes within the test window.
struct HungDialer;

impl UpstreamDialer for HungDialer {
    fn dial(&self, _addr: SocketAddr) -> DialFuture {
        Box::pin(async move {
            tokio::time::sleep(Duration::from_secs(60)).await;
            Err(io::Error::new(io::ErrorKind::TimedOut, "never"))
        })
    }
}

async fn read_reply(peer: &mut DuplexStream) -> NodeMessage {
    match tokio::time::timeout(Duration::from_secs(2), read_node_message(peer))
        .await
        .expect("reply bound")
        .expect("reply read")
    {
        Some((message, _)) => message,
        None => panic!("channel closed before a reply frame"),
    }
}

async fn read_reject(peer: &mut DuplexStream) -> ServiceRejectCode {
    match read_reply(peer).await {
        NodeMessage::TcpReject(TcpReject { code }) => code,
        other => panic!("expected tcp.reject, got {other:?}"),
    }
}

async fn assert_closed_without_frame(peer: &mut DuplexStream) {
    let mut buffer = [0u8; 256];
    let read = tokio::time::timeout(Duration::from_secs(2), peer.read(&mut buffer))
        .await
        .expect("close bound")
        .expect("close read");
    assert_eq!(read, 0, "channel must close without any reply frame");
}

/// Spawns `serve_inbound` on one side of a duplex pair.
///
/// The channel side sees the peer as the entry node; the returned handle is
/// the entry side of the channel. The `tcp.open` frame is passed to the
/// handler directly because real classification already consumed it from the
/// stream.
fn spawn_owner(
    coord: &Arc<TcpCoordinator>,
    generation: u64,
    negotiated: NegotiatedSession,
    entry_id: &str,
    grant_id: &str,
) -> (DuplexStream, tokio::task::JoinHandle<()>) {
    let (channel, peer) = tokio::io::duplex(256 * 1024);
    let coord = Arc::clone(coord);
    let open = TcpOpen {
        entry_id: entry_id.to_owned(),
        grant_id: grant_id.to_owned(),
    };
    let join = tokio::spawn(async move {
        coord
            .serve_inbound(PEER_ID.to_owned(), generation, &negotiated, open, channel)
            .await;
    });
    (peer, join)
}

fn assert_resources_released(coord: &TcpCoordinator) {
    assert_eq!(coord.in_flight(), 0, "no lease may remain");
    assert_eq!(coord.budget_usage(), (0, 0), "no permit may remain");
}

#[tokio::test]
async fn owner_protocol_gate_closes_without_any_frame() {
    let fixture = OwnerFixture::new(TcpLimits::default());
    let upstream = EchoUpstream::start().await;
    fixture.set_inbound_grant(PEER_ID, GRANT);
    fixture.add_tcp_group("g", "webui-tcp", upstream.addr.port());
    fixture.coord.on_session_ready(PEER_ID, 7, &ready_tcp());
    // Protocol major 2: the protocol gate rejects 5.0 with no frame.
    let session11 = negotiated(ProtocolVersion::new(2, 0), Some(1));
    let (mut peer, join) = spawn_owner(&fixture.coord, 7, session11, "webui-tcp", GRANT);
    assert_closed_without_frame(&mut peer).await;
    join.await.expect("join");
    assert_eq!(
        upstream.accepts(),
        0,
        "rejected session must not dial upstream"
    );
    assert_resources_released(&fixture.coord);

    // Negotiated tcp:1 but missing tcp.complete:1 disables TCP before
    // any channel can be used; the owner still closes without any reply frame.
    let session_missing_completion = negotiated_without_completion(ProtocolVersion::new(1, 0), 1);
    let (mut peer, join) = spawn_owner(
        &fixture.coord,
        7,
        session_missing_completion,
        "webui-tcp",
        GRANT,
    );
    assert_closed_without_frame(&mut peer).await;
    join.await.expect("join");
    assert_eq!(
        upstream.accepts(),
        0,
        "missing tcp.complete must not dial upstream"
    );
    assert_resources_released(&fixture.coord);

    // Negotiated tcp:2 is equally disabled.
    let tcp2 = negotiated(ProtocolVersion::new(1, 0), Some(2));
    let (mut peer, join) = spawn_owner(&fixture.coord, 7, tcp2, "webui-tcp", GRANT);
    assert_closed_without_frame(&mut peer).await;
    join.await.expect("join");
    assert_eq!(upstream.accepts(), 0);
    assert_resources_released(&fixture.coord);
}

#[tokio::test]
async fn owner_rejects_without_dialing_upstream() {
    let fixture = OwnerFixture::new(TcpLimits::default());
    let upstream = EchoUpstream::start().await;
    fixture.add_tcp_group("g", "webui-tcp", upstream.addr.port());
    fixture
        .registry
        .add_group("h", &http_group_toml("api", "/api/"))
        .expect("add http group");

    // 5.1: no Ready session at this generation.
    let (mut peer, join) = spawn_owner(&fixture.coord, 99, ready_tcp(), "webui-tcp", GRANT);
    assert_eq!(read_reject(&mut peer).await, ServiceRejectCode::Unavailable);
    join.await.expect("join");
    assert_closed_without_frame(&mut peer).await;
    assert_eq!(upstream.accepts(), 0);
    assert_resources_released(&fixture.coord);

    // Register a current generation but no inbound grant: 5.2 unauthorized.
    fixture.coord.on_session_ready(PEER_ID, 3, &ready_tcp());
    let (mut peer, join) = spawn_owner(&fixture.coord, 3, ready_tcp(), "webui-tcp", GRANT);
    assert_eq!(
        read_reject(&mut peer).await,
        ServiceRejectCode::Unauthorized
    );
    join.await.expect("join");
    assert_eq!(upstream.accepts(), 0);
    assert_resources_released(&fixture.coord);

    // Wrong grant id on an active edge: unauthorized.
    fixture.set_inbound_grant(PEER_ID, GRANT);
    let (mut peer, join) = spawn_owner(&fixture.coord, 3, ready_tcp(), "webui-tcp", OTHER_GRANT);
    assert_eq!(
        read_reject(&mut peer).await,
        ServiceRejectCode::Unauthorized
    );
    join.await.expect("join");
    assert_eq!(upstream.accepts(), 0);

    // 5.3: entry does not exist.
    let (mut peer, join) = spawn_owner(&fixture.coord, 3, ready_tcp(), "missing", GRANT);
    assert_eq!(read_reject(&mut peer).await, ServiceRejectCode::NotFound);
    join.await.expect("join");
    assert_eq!(upstream.accepts(), 0);

    // 5.4: entry exists but is an http_path entry.
    let (mut peer, join) = spawn_owner(&fixture.coord, 3, ready_tcp(), "api", GRANT);
    assert_eq!(read_reject(&mut peer).await, ServiceRejectCode::NotFound);
    join.await.expect("join");
    assert_eq!(upstream.accepts(), 0);

    // 5.5: entry switched to local visibility -> unauthorized.
    fixture
        .registry
        .update_group(
            "g",
            &tcp_group_toml("webui-tcp", "local", upstream.addr.port()),
        )
        .expect("update group");
    let (mut peer, join) = spawn_owner(&fixture.coord, 3, ready_tcp(), "webui-tcp", GRANT);
    assert_eq!(
        read_reject(&mut peer).await,
        ServiceRejectCode::Unauthorized
    );
    join.await.expect("join");
    assert_eq!(upstream.accepts(), 0);

    // Revoked fence: same active grant after a published revocation is denied.
    fixture
        .registry
        .update_group(
            "g",
            &tcp_group_toml("webui-tcp", "shared", upstream.addr.port()),
        )
        .expect("update group");
    fixture
        .coord
        .publish_inbound_revocation(PEER_ID, GRANT, 1, Instant::now());
    let (mut peer, join) = spawn_owner(&fixture.coord, 3, ready_tcp(), "webui-tcp", GRANT);
    assert_eq!(
        read_reject(&mut peer).await,
        ServiceRejectCode::Unauthorized
    );
    join.await.expect("join");
    assert_eq!(upstream.accepts(), 0);
    assert_resources_released(&fixture.coord);
}

#[tokio::test]
async fn owner_budget_overload_and_release_recovery() {
    let limits = TcpLimits {
        per_service_in_flight: 1,
        global_in_flight: 8,
        ..TcpLimits::default()
    };
    let fixture = OwnerFixture::new(limits);
    let upstream = EchoUpstream::start().await;
    fixture.set_inbound_grant(PEER_ID, GRANT);
    fixture.add_tcp_group("g", "webui-tcp", upstream.addr.port());
    fixture.coord.on_session_ready(PEER_ID, 4, &ready_tcp());

    // First connection is accepted and stays open holding its permit.
    let (mut first, first_join) = spawn_owner(&fixture.coord, 4, ready_tcp(), "webui-tcp", GRANT);
    match read_reply(&mut first).await {
        NodeMessage::TcpAccept(_) => {}
        other => panic!("expected tcp.accept, got {other:?}"),
    }
    assert_eq!(fixture.coord.in_flight(), 1);
    assert_eq!(fixture.coord.budget_usage(), (1, 1));

    // Second connection hits 5.6 overloaded without dialing or leasing.
    let (mut second, second_join) = spawn_owner(&fixture.coord, 4, ready_tcp(), "webui-tcp", GRANT);
    assert_eq!(
        read_reject(&mut second).await,
        ServiceRejectCode::Overloaded
    );
    second_join.await.expect("join");
    assert_closed_without_frame(&mut second).await;
    assert_eq!(upstream.accepts(), 1, "overloaded connection must not dial");
    assert_eq!(fixture.coord.in_flight(), 1);

    // Close the first connection; the permit is released immediately.
    drop(first);
    first_join.await.expect("join");
    assert_resources_released(&fixture.coord);

    // A new connection is admitted again.
    let (mut third, third_join) = spawn_owner(&fixture.coord, 4, ready_tcp(), "webui-tcp", GRANT);
    match read_reply(&mut third).await {
        NodeMessage::TcpAccept(_) => {}
        other => panic!("expected tcp.accept, got {other:?}"),
    }
    assert_eq!(fixture.coord.in_flight(), 1);
    drop(third);
    third_join.await.expect("join");
    assert_resources_released(&fixture.coord);
}

#[tokio::test]
async fn owner_upstream_failure_and_dial_deadline_release_once() {
    let limits = TcpLimits {
        connect_timeout: Duration::from_millis(40),
        reply_write_timeout: Duration::from_secs(1),
        ..TcpLimits::default()
    };
    let fixture = OwnerFixture::with_dialer(limits.clone(), Some(Arc::new(ImmediateFailDialer)));
    fixture.set_inbound_grant(PEER_ID, GRANT);
    fixture
        .registry
        .add_group("g", &tcp_group_toml("webui-tcp", "shared", 9))
        .expect("add group");
    fixture.coord.on_session_ready(PEER_ID, 2, &ready_tcp());

    let (mut peer, join) = spawn_owner(&fixture.coord, 2, ready_tcp(), "webui-tcp", GRANT);
    assert_eq!(
        read_reject(&mut peer).await,
        ServiceRejectCode::UpstreamFailure
    );
    join.await.expect("join");
    assert_closed_without_frame(&mut peer).await;
    assert_resources_released(&fixture.coord);

    // Dial that exceeds connect_timeout yields `deadline` and releases once.
    let fixture = OwnerFixture::with_dialer(limits, Some(Arc::new(HungDialer)));
    let upstream = EchoUpstream::start().await;
    fixture.set_inbound_grant(PEER_ID, GRANT);
    fixture.add_tcp_group("g", "webui-tcp", upstream.addr.port());
    fixture.coord.on_session_ready(PEER_ID, 2, &ready_tcp());
    let (mut peer, join) = spawn_owner(&fixture.coord, 2, ready_tcp(), "webui-tcp", GRANT);
    assert_eq!(read_reject(&mut peer).await, ServiceRejectCode::Deadline);
    join.await.expect("join");
    assert_closed_without_frame(&mut peer).await;
    assert_eq!(upstream.accepts(), 0);
    assert_resources_released(&fixture.coord);
}

#[tokio::test]
async fn owner_real_closed_upstream_is_rejected_with_default_timeout() {
    let limits = TcpLimits::default();
    let reply_timeout = limits.connect_timeout + Duration::from_secs(2);
    let fixture = OwnerFixture::new(limits);
    let closed_port = {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        listener.local_addr().expect("addr").port()
    };
    fixture.set_inbound_grant(PEER_ID, GRANT);
    fixture.add_tcp_group("g", "webui-tcp", closed_port);
    fixture.coord.on_session_ready(PEER_ID, 2, &ready_tcp());
    let (mut peer, join) = spawn_owner(&fixture.coord, 2, ready_tcp(), "webui-tcp", GRANT);
    let reply = tokio::time::timeout(reply_timeout, read_node_message(&mut peer))
        .await
        .expect("reply bound")
        .expect("reply read");
    assert!(matches!(
        reply,
        Some((
            NodeMessage::TcpReject(TcpReject {
                code: ServiceRejectCode::UpstreamFailure
            }),
            _
        ))
    ));
    join.await.expect("join");
    assert_closed_without_frame(&mut peer).await;
    assert_resources_released(&fixture.coord);
}

#[tokio::test]
async fn owner_accept_after_dial_then_half_close_and_bytes_flow() {
    let fixture = OwnerFixture::new(TcpLimits::default());
    let upstream = HalfCloseUpstream::start().await;
    fixture.set_inbound_grant(PEER_ID, GRANT);
    fixture.add_tcp_group("g", "webui-tcp", upstream.addr.port());
    fixture.coord.on_session_ready(PEER_ID, 5, &ready_tcp());

    let (mut peer, join) = spawn_owner(&fixture.coord, 5, ready_tcp(), "webui-tcp", GRANT);
    match read_reply(&mut peer).await {
        NodeMessage::TcpAccept(_) => {}
        other => panic!("expected tcp.accept, got {other:?}"),
    }
    // After accept: raw bytes both ways and half-close preservation.
    peer.write_all(b"ping").await.expect("write payload");
    peer.flush().await.expect("flush");
    // Half-close the write direction: upstream sees EOF and answers.
    peer.shutdown().await.expect("half close");
    let mut reply = Vec::new();
    tokio::time::timeout(Duration::from_secs(2), peer.read_to_end(&mut reply))
        .await
        .expect("reply bound")
        .expect("read reply");
    assert_eq!(String::from_utf8_lossy(&reply), "done:ping");
    join.await.expect("join");
    assert_resources_released(&fixture.coord);
    assert_eq!(upstream.accepts(), 1);
}

#[tokio::test]
async fn owner_cancel_during_dial_closes_without_frame_and_releases_once() {
    let limits = TcpLimits {
        connect_timeout: Duration::from_secs(5),
        revocation_grace: Duration::from_secs(5),
        ..TcpLimits::default()
    };
    let gate = Arc::new(Semaphore::new(0));
    let attempts = Arc::new(AtomicUsize::new(0));
    let fixture = OwnerFixture::with_dialer(
        limits,
        Some(Arc::new(GatedDialer {
            gate: Arc::clone(&gate),
            attempts: Arc::clone(&attempts),
        })),
    );
    let upstream = EchoUpstream::start().await;
    fixture.set_inbound_grant(PEER_ID, GRANT);
    fixture.add_tcp_group("g", "webui-tcp", upstream.addr.port());
    fixture.coord.on_session_ready(PEER_ID, 6, &ready_tcp());

    let (mut peer, join) = spawn_owner(&fixture.coord, 6, ready_tcp(), "webui-tcp", GRANT);
    // Wait until admission registered the lease and blocked inside 5.7 dial.
    let deadline = Instant::now() + Duration::from_secs(2);
    while fixture.coord.in_flight() == 0 {
        assert!(Instant::now() < deadline, "lease was not registered");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(attempts.load(Ordering::SeqCst), 1);
    // Capture the lease on an entry change and force-cancel before the grace
    // deadline: forced cancel first -> 0 frames, channel closed, release once.
    let captured = fixture
        .coord
        .publish_entry_change("webui-tcp", Instant::now());
    assert_eq!(captured.len(), 1);
    assert_eq!(fixture.coord.force_cancel_captured(&captured), 1);
    join.await.expect("join");
    assert_closed_without_frame(&mut peer).await;
    assert_resources_released(&fixture.coord);
    assert_eq!(upstream.accepts(), 0);
}

#[tokio::test]
async fn owner_captured_lease_reverify_failure_rejects_without_accepting() {
    let limits = TcpLimits {
        revocation_grace: Duration::from_secs(5),
        ..TcpLimits::default()
    };
    let gate = Arc::new(Semaphore::new(0));
    let attempts = Arc::new(AtomicUsize::new(0));
    let fixture = OwnerFixture::with_dialer(
        limits,
        Some(Arc::new(GatedDialer {
            gate: Arc::clone(&gate),
            attempts: Arc::clone(&attempts),
        })),
    );
    let upstream = EchoUpstream::start().await;
    fixture.set_inbound_grant(PEER_ID, GRANT);
    fixture.add_tcp_group("g", "webui-tcp", upstream.addr.port());
    fixture.coord.on_session_ready(PEER_ID, 8, &ready_tcp());

    let (mut peer, join) = spawn_owner(&fixture.coord, 8, ready_tcp(), "webui-tcp", GRANT);
    let deadline = Instant::now() + Duration::from_secs(2);
    while fixture.coord.in_flight() == 0 {
        assert!(Instant::now() < deadline, "lease was not registered");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Entry switches to local while the dial is in flight (event section
    // publishes the new snapshot and captures the lease under one lock).
    fixture
        .registry
        .update_group(
            "g",
            &tcp_group_toml("webui-tcp", "local", upstream.addr.port()),
        )
        .expect("update group");
    let captured = fixture
        .coord
        .publish_entry_change("webui-tcp", Instant::now());
    assert_eq!(captured.len(), 1);
    // Dial completes inside the grace window: re-verification must fail and
    // no tcp.accept may be written.
    gate.add_permits(1);
    assert_eq!(
        read_reject(&mut peer).await,
        ServiceRejectCode::Unauthorized
    );
    join.await.expect("join");
    assert_closed_without_frame(&mut peer).await;
    assert_resources_released(&fixture.coord);
    assert_eq!(upstream.accepts(), 1, "dial did complete before re-check");
}

#[tokio::test]
async fn owner_reply_write_window_closed_by_past_grace_writes_nothing() {
    let limits = TcpLimits {
        connect_timeout: Duration::from_secs(5),
        reply_write_timeout: Duration::from_secs(1),
        revocation_grace: Duration::from_secs(1),
        ..TcpLimits::default()
    };
    let gate = Arc::new(Semaphore::new(0));
    let attempts = Arc::new(AtomicUsize::new(0));
    let fixture = OwnerFixture::with_dialer(
        limits,
        Some(Arc::new(GatedDialer {
            gate: Arc::clone(&gate),
            attempts: Arc::clone(&attempts),
        })),
    );
    let closed_port = {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        listener.local_addr().expect("addr").port()
    };
    fixture.set_inbound_grant(PEER_ID, GRANT);
    fixture
        .registry
        .add_group("g", &tcp_group_toml("webui-tcp", "shared", closed_port))
        .expect("add group");
    fixture.coord.on_session_ready(PEER_ID, 9, &ready_tcp());

    let (mut peer, join) = spawn_owner(&fixture.coord, 9, ready_tcp(), "webui-tcp", GRANT);
    let deadline = Instant::now() + Duration::from_secs(2);
    while fixture.coord.in_flight() == 0 {
        assert!(Instant::now() < deadline, "lease was not registered");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // Capture with t0 already in the past so the grace deadline is expired:
    // D_write = min(now + reply_timeout, t0 + grace) <= now -> no write at all.
    let past = Instant::now() - Duration::from_secs(10);
    let captured = fixture.coord.publish_entry_change("webui-tcp", past);
    assert_eq!(captured.len(), 1);
    // Dial completes and fails (closed upstream port) inside the expired grace.
    gate.add_permits(1);
    join.await.expect("join");
    assert_closed_without_frame(&mut peer).await;
    assert_resources_released(&fixture.coord);
}

#[tokio::test]
async fn owner_cancel_during_copy_closes_both_ends_and_releases_once() {
    let fixture = OwnerFixture::new(TcpLimits::default());
    let upstream = EchoUpstream::start().await;
    fixture.set_inbound_grant(PEER_ID, GRANT);
    fixture.add_tcp_group("g", "webui-tcp", upstream.addr.port());
    fixture.coord.on_session_ready(PEER_ID, 11, &ready_tcp());

    let (mut peer, join) = spawn_owner(&fixture.coord, 11, ready_tcp(), "webui-tcp", GRANT);
    match read_reply(&mut peer).await {
        NodeMessage::TcpAccept(_) => {}
        other => panic!("expected tcp.accept, got {other:?}"),
    }
    peer.write_all(b"echo-me").await.expect("write");
    let mut heard = [0u8; 7];
    peer.read_exact(&mut heard).await.expect("echo");
    assert_eq!(&heard, b"echo-me");
    assert_eq!(fixture.coord.in_flight(), 1);
    // Capture and force-cancel the established connection.
    let captured = fixture
        .coord
        .publish_entry_change("webui-tcp", Instant::now());
    assert_eq!(captured.len(), 1);
    assert_eq!(fixture.coord.force_cancel_captured(&captured), 1);
    join.await.expect("join");
    assert_closed_without_frame(&mut peer).await;
    assert_resources_released(&fixture.coord);
}

#[tokio::test]
async fn copy_preserves_half_close_in_both_directions() {
    // client <-> pump_left | pump_right <-> upstream
    let (mut client, pump_left) = tokio::io::duplex(4096);
    let (pump_right, mut upstream) = tokio::io::duplex(4096);
    let pump = tokio::spawn(async move {
        copy_bidirectional_guarded(pump_left, pump_right, 1024, None, None).await
    });
    client.write_all(b"hello").await.expect("write request");
    client.shutdown().await.expect("half close client");
    let mut received = Vec::new();
    let mut buffer = [0u8; 16];
    loop {
        let read = upstream.read(&mut buffer).await.expect("read request");
        if read == 0 {
            break;
        }
        received.extend_from_slice(&buffer[..read]);
    }
    assert_eq!(&received, b"hello");
    // The reverse direction still works after the forward half-close.
    upstream.write_all(b"world").await.expect("write response");
    upstream.shutdown().await.expect("half close upstream");
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).await.expect("read response");
    assert_eq!(&reply, b"world");
    let outcome = pump.await.expect("pump join");
    assert_eq!(
        outcome,
        CopyOutcome::Completed {
            left_to_right: 5,
            right_to_left: 5
        }
    );
}

#[tokio::test]
async fn copy_is_bounded_by_backpressure_and_loses_no_bytes() {
    // Tiny duplex capacities force the pump to stop reading when the sink
    // blocks; the buffer bound keeps the client's forward progress limited.
    let (mut client, pump_left) = tokio::io::duplex(512);
    let (pump_right, mut upstream) = tokio::io::duplex(64);
    let buffer_bytes = 4096;
    let pump = tokio::spawn(async move {
        copy_bidirectional_guarded(pump_left, pump_right, buffer_bytes, None, None).await
    });
    let payload: Vec<u8> = (0..5000u32).map(|value| (value % 251) as u8).collect();
    let expected = payload.clone();
    let written = Arc::new(AtomicUsize::new(0));
    let written_task = Arc::clone(&written);
    let writer = tokio::spawn(async move {
        for chunk in payload.chunks(64) {
            client.write_all(chunk).await.expect("chunk write");
            written_task.fetch_add(chunk.len(), Ordering::SeqCst);
        }
        client.shutdown().await.expect("shutdown writer");
        // Keep the stream alive until the test ends.
        client
    });
    // Let the pump fill the buffers and block on the unread sink.
    tokio::time::sleep(Duration::from_millis(150)).await;
    let progress = written.load(Ordering::SeqCst);
    assert!(progress > 0, "some bytes must have been accepted");
    assert!(
        progress < 5000,
        "backpressure must stop the writer before all bytes are buffered, progress={progress}"
    );
    // Drain the sink slowly and verify every byte arrives in order.
    let mut received = Vec::new();
    let mut chunk = [0u8; 32];
    loop {
        let read = upstream.read(&mut chunk).await.expect("upstream read");
        if read == 0 {
            break;
        }
        received.extend_from_slice(&chunk[..read]);
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    // Half-close the upstream write side so the reverse direction finishes.
    upstream.shutdown().await.expect("shutdown upstream");
    let _client = writer.await.expect("writer join");
    let outcome = pump.await.expect("pump join");
    assert_eq!(received, expected);
    assert_eq!(
        outcome,
        CopyOutcome::Completed {
            left_to_right: 5000,
            right_to_left: 0
        }
    );
}

#[tokio::test]
async fn copy_cancel_ends_blocked_backpressure_promptly() {
    let (mut client, pump_left) = tokio::io::duplex(256);
    let (pump_right, _upstream) = tokio::io::duplex(64);
    let (tx, mut rx) = watch::channel(false);
    let writer = tokio::spawn(async move {
        // The unread sink blocks the pump after one buffer; the writer blocks
        // on its own duplex once both buffers are full.
        let payload = vec![7u8; 16 * 1024];
        let _ = client.write_all(&payload).await;
        client
    });
    let pump = tokio::spawn(async move {
        copy_bidirectional_guarded(pump_left, pump_right, 4096, Some(&mut rx), None).await
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        !pump.is_finished(),
        "pump must still be blocked on backpressure"
    );
    let result = tokio::time::timeout(Duration::from_secs(2), async {
        tx.send(true).expect("send cancel");
        pump.await.expect("pump join")
    })
    .await
    .expect("cancel bound");
    match result {
        CopyOutcome::Cancelled { .. } => {}
        other => panic!("expected cancelled outcome, got {other:?}"),
    }
    // The blocked writer unblocks once the pump end is closed.
    tokio::time::timeout(Duration::from_secs(2), writer)
        .await
        .expect("writer unblocks")
        .expect("writer join");
}

#[tokio::test]
async fn entry_denies_before_opening_a_channel() {
    let fixture = OwnerFixture::new(TcpLimits::default());
    // Mapping inactive -> denied without a channel.
    let (client, _server) = tokio::io::duplex(1024);
    let outcome = Arc::clone(&fixture.coord)
        .serve_local_connection(PEER_ID.to_owned(), "webui-tcp".to_owned(), false, client)
        .await;
    assert_eq!(outcome, EntryOutcome::Denied(EntryDenial::MappingInactive));
    // Mapping active but no Ready session -> session not ready.
    let (client, _server) = tokio::io::duplex(1024);
    let outcome = Arc::clone(&fixture.coord)
        .serve_local_connection(PEER_ID.to_owned(), "webui-tcp".to_owned(), true, client)
        .await;
    assert_eq!(outcome, EntryOutcome::Denied(EntryDenial::SessionNotReady));
    // Session without tcp capabilities -> protocol not ready.
    fixture
        .coord
        .on_session_ready(PEER_ID, 12, &negotiated(ProtocolVersion::new(1, 0), None));
    let (client, _server) = tokio::io::duplex(1024);
    let outcome = Arc::clone(&fixture.coord)
        .serve_local_connection(PEER_ID.to_owned(), "webui-tcp".to_owned(), true, client)
        .await;
    assert_eq!(outcome, EntryOutcome::Denied(EntryDenial::ProtocolNotReady));
    // tcp:1 but missing tcp.complete:1 -> protocol not ready before any
    // channel is opened.
    fixture.coord.on_session_ready(
        PEER_ID,
        12,
        &negotiated_without_completion(ProtocolVersion::new(1, 0), 1),
    );
    let (client, _server) = tokio::io::duplex(1024);
    let outcome = Arc::clone(&fixture.coord)
        .serve_local_connection(PEER_ID.to_owned(), "webui-tcp".to_owned(), true, client)
        .await;
    assert_eq!(outcome, EntryOutcome::Denied(EntryDenial::ProtocolNotReady));
    // tcp:1 with tcp.complete:1 but no active outbound grant -> unauthorized.
    fixture.coord.on_session_ready(PEER_ID, 12, &ready_tcp());
    let (client, _server) = tokio::io::duplex(1024);
    let outcome = Arc::clone(&fixture.coord)
        .serve_local_connection(PEER_ID.to_owned(), "webui-tcp".to_owned(), true, client)
        .await;
    assert_eq!(outcome, EntryOutcome::Denied(EntryDenial::Unauthorized));
    // Active outbound grant but no synchronized projection -> not found.
    set_relation(&fixture.db, PEER_ID, "outbound", GRANT);
    let (client, _server) = tokio::io::duplex(1024);
    let outcome = Arc::clone(&fixture.coord)
        .serve_local_connection(PEER_ID.to_owned(), "webui-tcp".to_owned(), true, client)
        .await;
    assert_eq!(outcome, EntryOutcome::Denied(EntryDenial::NotFound));
    // None of the denied paths opened a channel or acquired a lease.
    assert_resources_released(&fixture.coord);
    assert!(fixture.coord.entry_rejections().is_empty());
}

#[test]
fn limits_clamp_buffer_bytes_to_r7_64_kib_ceiling() {
    // Oversized input is clamped to R7's 64 KiB per-direction ceiling.
    let oversized = TcpLimits {
        buffer_bytes: 4 * 1024 * 1024,
        ..TcpLimits::default()
    }
    .normalized();
    assert_eq!(oversized.buffer_bytes, DEFAULT_TCP_BUFFER_BYTES);
    let maxed = TcpLimits {
        buffer_bytes: usize::MAX,
        ..TcpLimits::default()
    }
    .normalized();
    assert_eq!(maxed.buffer_bytes, DEFAULT_TCP_BUFFER_BYTES);
    // Zero falls back to the default ceiling, never to an unbounded buffer.
    let zero = TcpLimits {
        buffer_bytes: 0,
        ..TcpLimits::default()
    }
    .normalized();
    assert_eq!(zero.buffer_bytes, DEFAULT_TCP_BUFFER_BYTES);
    // A smaller explicit value stays untouched.
    let small = TcpLimits {
        buffer_bytes: 1024,
        ..TcpLimits::default()
    }
    .normalized();
    assert_eq!(small.buffer_bytes, 1024);
}

#[tokio::test]
async fn copy_clamps_oversized_buffer_input_and_loses_no_bytes() {
    // Even when the caller asks for a 1 MiB buffer, the pump never holds more
    // than 64 KiB per direction: with a small unread sink the source cannot
    // push more than the clamped buffer plus the tiny duplex capacity.
    let (mut client, pump_left) = tokio::io::duplex(4096);
    let (pump_right, mut upstream) = tokio::io::duplex(64);
    let pump = tokio::spawn(async move {
        copy_bidirectional_guarded(pump_left, pump_right, 1024 * 1024, None, None).await
    });
    let payload: Vec<u8> = (0..200_000u32).map(|value| (value % 251) as u8).collect();
    let expected = payload.clone();
    let written = Arc::new(AtomicUsize::new(0));
    let written_task = Arc::clone(&written);
    let writer = tokio::spawn(async move {
        for chunk in payload.chunks(256) {
            client.write_all(chunk).await.expect("chunk write");
            written_task.fetch_add(chunk.len(), Ordering::SeqCst);
        }
        client.shutdown().await.expect("shutdown writer");
        client
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    let progress = written.load(Ordering::SeqCst);
    assert!(
        progress < 96 * 1024,
        "1 MiB request must be clamped to 64 KiB, progress={progress}"
    );
    let mut received = Vec::with_capacity(expected.len());
    let mut chunk = [0u8; 4096];
    loop {
        let read = upstream.read(&mut chunk).await.expect("upstream read");
        if read == 0 {
            break;
        }
        received.extend_from_slice(&chunk[..read]);
    }
    upstream.shutdown().await.expect("shutdown upstream");
    let _client = writer.await.expect("writer join");
    let outcome = pump.await.expect("pump join");
    assert_eq!(received, expected);
    assert_eq!(
        outcome,
        CopyOutcome::Completed {
            left_to_right: 200_000,
            right_to_left: 0
        }
    );
}

#[test]
fn entry_rejections_stay_bounded_under_continuous_rejects() {
    let fixture = OwnerFixture::new(TcpLimits::default());
    for index in 0..(MAX_ENTRY_REJECTION_RECORDS * 2) {
        fixture.coord.record_entry_rejection(
            PEER_ID,
            &format!("entry-{index}"),
            ServiceRejectCode::Unauthorized,
        );
        let snapshot = fixture.coord.entry_rejections();
        assert!(snapshot.len() <= MAX_ENTRY_REJECTION_RECORDS);
    }
    let snapshot = fixture.coord.entry_rejections();
    assert_eq!(snapshot.len(), MAX_ENTRY_REJECTION_RECORDS);
    // Oldest records rotate out; the newest record is retained last.
    assert_eq!(
        snapshot.first().map(|record| record.entry_id.as_str()),
        Some(format!("entry-{MAX_ENTRY_REJECTION_RECORDS}").as_str())
    );
    assert_eq!(
        snapshot.last().map(|record| record.entry_id.as_str()),
        Some(format!("entry-{}", MAX_ENTRY_REJECTION_RECORDS * 2 - 1).as_str())
    );
}

fn peer_close_signal(kind: PeerCloseKind) -> (Arc<tokio::sync::Notify>, PeerClosedSignal) {
    let notify = Arc::new(tokio::sync::Notify::new());
    let notify_task = Arc::clone(&notify);
    let signal = PeerClosedSignal::from_future(
        kind,
        Box::pin(async move {
            notify_task.notified().await;
        }),
    );
    (notify, signal)
}

fn peer_close_signal_with_completion(
    kind: PeerCloseKind,
    completion_confirmed: bool,
) -> (Arc<tokio::sync::Notify>, PeerClosedSignal) {
    let notify = Arc::new(tokio::sync::Notify::new());
    let notify_task = Arc::clone(&notify);
    let signal = PeerClosedSignal::from_future_with_completion(
        kind,
        completion_confirmed,
        Box::pin(async move {
            notify_task.notified().await;
        }),
    );
    (notify, signal)
}

#[tokio::test]
async fn copy_entry_side_peer_close_aborts_both_directions_immediately() {
    // Entry side (Right): an owner close observed while the entry is still
    // copying is always an abort; both blocked directions stop right away with
    // no timer and no drain.
    let (mut client_peer, pump_left) = tokio::io::duplex(64);
    let (pump_right, mut upstream_peer) = tokio::io::duplex(64);
    let (notify, mut signal) = peer_close_signal(PeerCloseKind::WithoutPeerEof);
    let pump = tokio::spawn(async move {
        copy_bidirectional_guarded(
            pump_left,
            pump_right,
            4096,
            None,
            Some((&mut signal, ChannelSide::Right)),
        )
        .await
    });
    let client_writer = tokio::spawn(async move {
        let _ = client_peer.write_all(&vec![1u8; 32 * 1024]).await;
        client_peer
    });
    let upstream_writer = tokio::spawn(async move {
        let _ = upstream_peer.write_all(&vec![2u8; 32 * 1024]).await;
        upstream_peer
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        !pump.is_finished(),
        "both directions are blocked under backpressure"
    );
    notify.notify_one();
    let started = std::time::Instant::now();
    let outcome = tokio::time::timeout(Duration::from_secs(2), pump)
        .await
        .expect("abort bound")
        .expect("pump join");
    assert!(matches!(outcome, CopyOutcome::Failed { .. }));
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "entry abort must not wait for a drain, elapsed={:?}",
        started.elapsed()
    );
    drop(client_writer.await);
    drop(upstream_writer.await);
}

#[tokio::test]
async fn copy_owner_side_close_without_peer_eof_aborts_immediately() {
    // Owner side (Left): abrupt close without prior peer EOF stops the
    // blocked drain direction immediately (no timer).
    let (mut channel_peer, pump_left) = tokio::io::duplex(64);
    let (pump_right, upstream_peer) = tokio::io::duplex(64);
    let (notify, mut signal) = peer_close_signal(PeerCloseKind::WithoutPeerEof);
    let pump = tokio::spawn(async move {
        copy_bidirectional_guarded(
            pump_left,
            pump_right,
            4096,
            None,
            Some((&mut signal, ChannelSide::Left)),
        )
        .await
    });
    let writer = tokio::spawn(async move {
        let _ = channel_peer.write_all(&vec![3u8; 32 * 1024]).await;
        channel_peer
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(!pump.is_finished());
    notify.notify_one();
    let started = std::time::Instant::now();
    let outcome = tokio::time::timeout(Duration::from_secs(2), pump)
        .await
        .expect("abort bound")
        .expect("pump join");
    assert!(matches!(outcome, CopyOutcome::Failed { .. }));
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "abrupt close must not drain, elapsed={:?}",
        started.elapsed()
    );
    drop(writer.await);
    drop(upstream_peer);
}

#[tokio::test]
async fn copy_owner_side_graceful_close_drains_paused_sink_without_timer() {
    // Owner side (Left): peer EOF then close (graceful); the channel-to-sink
    // direction keeps draining while the sink is paused for 300 ms, then
    // delivers every byte and completes normally. left = channel, right =
    // upstream sink.
    let (mut channel_peer, pump_left) = tokio::io::duplex(8 * 1024);
    let (pump_right, mut sink_peer) = tokio::io::duplex(64);
    // Backward direction (sink -> channel) ends first: sink peer half-closes.
    sink_peer.shutdown().await.expect("sink EOF");
    let payload: Vec<u8> = (0..4096u32).map(|value| (value % 239) as u8).collect();
    let expected = payload.clone();
    let (notify, mut signal) = peer_close_signal(PeerCloseKind::AfterPeerEof);
    let pump = tokio::spawn(async move {
        copy_bidirectional_guarded(
            pump_left,
            pump_right,
            4096,
            None,
            Some((&mut signal, ChannelSide::Left)),
        )
        .await
    });
    // Channel peer sends its whole tail then half-closes; the sink is not read
    // yet so the drain blocks on the tiny sink buffer under backpressure.
    channel_peer.write_all(&payload).await.expect("write tail");
    channel_peer.shutdown().await.expect("peer EOF");
    tokio::time::sleep(Duration::from_millis(50)).await;
    notify.notify_one();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(
        !pump.is_finished(),
        "drain must wait for the paused sink without any timer"
    );
    // Resume the sink: every tail byte arrives and the copy completes.
    let mut received = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        let read = tokio::time::timeout(Duration::from_secs(2), sink_peer.read(&mut chunk))
            .await
            .expect("sink read bound")
            .expect("sink read");
        if read == 0 {
            break;
        }
        received.extend_from_slice(&chunk[..read]);
    }
    assert_eq!(received, expected);
    let outcome = tokio::time::timeout(Duration::from_secs(2), pump)
        .await
        .expect("pump bound")
        .expect("pump join");
    assert_eq!(
        outcome,
        CopyOutcome::Completed {
            left_to_right: 4096,
            right_to_left: 0,
        }
    );
}

#[tokio::test]
async fn copy_owner_side_graceful_close_stops_write_into_channel_when_unfinished() {
    // Owner side (Left): peer EOF then close while the direction writing into
    // the closed channel is still blocked: that direction stops at once, the
    // channel-reading direction finishes immediately (EOF), outcome Failed.
    let (client_peer, pump_left) = tokio::io::duplex(64);
    let (pump_right, mut source_peer) = tokio::io::duplex(64);
    let (notify, mut signal) = peer_close_signal(PeerCloseKind::AfterPeerEof);
    let pump = tokio::spawn(async move {
        copy_bidirectional_guarded(
            pump_left,
            pump_right,
            4096,
            None,
            Some((&mut signal, ChannelSide::Left)),
        )
        .await
    });
    // Forward direction ends: channel peer (left) half-closes.
    drop(client_peer);
    // Backward direction (right -> left) is blocked writing the closed left
    // side because its peer is gone (write error) or full buffer; push data in.
    let writer = tokio::spawn(async move {
        let _ = source_peer.write_all(&vec![4u8; 32 * 1024]).await;
        source_peer
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    notify.notify_one();
    let outcome = tokio::time::timeout(Duration::from_secs(2), pump)
        .await
        .expect("pump bound")
        .expect("pump join");
    assert!(
        matches!(outcome, CopyOutcome::Failed { .. }),
        "expected Failed, got {outcome:?}"
    );
    drop(writer.await);
}

#[tokio::test]
async fn copy_owner_graceful_completion_waits_for_peer_close() {
    // Owner side (Left) completing both directions must keep the channel open
    // (and not return) until the entry closes it; then it completes.
    let (mut channel_peer, pump_left) = tokio::io::duplex(1024);
    let (pump_right, mut sink_peer) = tokio::io::duplex(1024);
    channel_peer.shutdown().await.expect("channel EOF");
    sink_peer.shutdown().await.expect("sink EOF");
    let (notify, mut signal) = peer_close_signal(PeerCloseKind::AfterPeerEof);
    let pump = tokio::spawn(async move {
        copy_bidirectional_guarded(
            pump_left,
            pump_right,
            4096,
            None,
            Some((&mut signal, ChannelSide::Left)),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(
        !pump.is_finished(),
        "owner must hold the channel open until the entry closer closes"
    );
    notify.notify_one();
    let outcome = tokio::time::timeout(Duration::from_secs(2), pump)
        .await
        .expect("pump bound")
        .expect("pump join");
    assert_eq!(
        outcome,
        CopyOutcome::Completed {
            left_to_right: 0,
            right_to_left: 0,
        }
    );
}

#[tokio::test]
async fn copy_owner_completion_wait_for_peer_close_is_cancellable() {
    let (mut channel_peer, pump_left) = tokio::io::duplex(1024);
    let (pump_right, mut sink_peer) = tokio::io::duplex(1024);
    channel_peer.shutdown().await.expect("channel EOF");
    sink_peer.shutdown().await.expect("sink EOF");
    let (_notify, mut signal) = peer_close_signal(PeerCloseKind::AfterPeerEof);
    let (cancel_tx, mut cancel_rx) = watch::channel(false);
    let pump = tokio::spawn(async move {
        copy_bidirectional_guarded(
            pump_left,
            pump_right,
            4096,
            Some(&mut cancel_rx),
            Some((&mut signal, ChannelSide::Left)),
        )
        .await
    });
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(!pump.is_finished());
    cancel_tx.send(true).expect("send cancel");
    let outcome = tokio::time::timeout(Duration::from_secs(2), pump)
        .await
        .expect("cancel bound")
        .expect("pump join");
    assert!(
        matches!(outcome, CopyOutcome::Cancelled { .. }),
        "cancel must end the wait immediately, got {outcome:?}"
    );
}

/// Duplex stream wrapper that fires a notification when its write half
/// completes shutdown: simulates a peer observing our CHANNEL_EOF and closing
/// immediately at that exact moment.
struct ShutdownNotifyingStream {
    inner: DuplexStream,
    shutdown_notify: Arc<tokio::sync::Notify>,
}

impl AsyncRead for ShutdownNotifyingStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for ShutdownNotifyingStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), io::Error>> {
        let ready = Pin::new(&mut self.inner).poll_shutdown(cx);
        if let Poll::Ready(Ok(())) = &ready {
            self.shutdown_notify.notify_one();
        }
        ready
    }
}

#[test]
fn owner_close_is_graceful_requires_peer_eof_local_eof_and_completion_marker() {
    assert!(owner_close_is_graceful(
        Some(PeerCloseKind::AfterPeerEof),
        true,
        true
    ));
    // Peer EOF alone is not enough: the owner must have actually sent its own
    // channel EOF (otherwise the entry could not have completed gracefully).
    assert!(!owner_close_is_graceful(
        Some(PeerCloseKind::AfterPeerEof),
        false,
        true
    ));
    // Both EOF facts without the negotiated completion marker are ambiguous
    // (R6 counterexample: entry aborted mid-drain after both sides sent EOF):
    // missing confirmation must fail closed as an abort.
    assert!(!owner_close_is_graceful(
        Some(PeerCloseKind::AfterPeerEof),
        true,
        false
    ));
    assert!(!owner_close_is_graceful(
        Some(PeerCloseKind::WithoutPeerEof),
        true,
        true
    ));
    assert!(!owner_close_is_graceful(
        Some(PeerCloseKind::WithoutPeerEof),
        false,
        true
    ));
    assert!(!owner_close_is_graceful(
        Some(PeerCloseKind::WithoutPeerEof),
        true,
        false
    ));
    assert!(!owner_close_is_graceful(None, true, true));
    assert!(!owner_close_is_graceful(None, true, false));
}

#[tokio::test]
async fn copy_owner_side_after_eof_close_without_local_eof_aborts_immediately() {
    // Peer sent EOF (channel peer wrote its tail then half-closed) and then
    // closed, but the owner's own outbound direction never finished (sink
    // never sent EOF), so the owner never sent its own EOF: the entry could
    // not have completed gracefully. The close must abort immediately instead
    // of draining to the paused sink forever.
    let (mut channel_peer, pump_left) = tokio::io::duplex(8 * 1024);
    let (pump_right, sink_peer) = tokio::io::duplex(64);
    let (notify, mut signal) = peer_close_signal(PeerCloseKind::AfterPeerEof);
    let pump = tokio::spawn(async move {
        copy_bidirectional_guarded(
            pump_left,
            pump_right,
            4096,
            None,
            Some((&mut signal, ChannelSide::Left)),
        )
        .await
    });
    let tail: Vec<u8> = (0..4096u32).map(|value| (value % 239) as u8).collect();
    channel_peer.write_all(&tail).await.expect("write tail");
    channel_peer.shutdown().await.expect("peer EOF");
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        !pump.is_finished(),
        "forward is blocked writing the paused sink"
    );
    notify.notify_one();
    let started = std::time::Instant::now();
    let outcome = tokio::time::timeout(Duration::from_secs(2), pump)
        .await
        .expect("abort bound")
        .expect("pump join");
    assert!(
        matches!(outcome, CopyOutcome::Failed { .. }),
        "expected immediate abort, got {outcome:?}"
    );
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "must abort without draining, elapsed={:?}",
        started.elapsed()
    );
    drop(channel_peer);
    drop(sink_peer);
}

#[tokio::test]
async fn copy_owner_side_close_racing_local_eof_shutdown_stays_graceful() {
    // The wrapper fires the peer-close signal synchronously when the local
    // channel write half completes its EOF shutdown (the peer observes our EOF
    // and closes at that same moment). Because the local EOF was actually sent
    // the close is graceful and the paused sink keeps receiving the full tail.
    let notify = Arc::new(tokio::sync::Notify::new());
    let (mut channel_peer, inner_left) = tokio::io::duplex(8 * 1024);
    let wrapped = ShutdownNotifyingStream {
        inner: inner_left,
        shutdown_notify: Arc::clone(&notify),
    };
    let (pump_right, mut sink_peer) = tokio::io::duplex(64);
    // Sink half-closes so the backward direction (writes into the channel)
    // completes its channel EOF shutdown; the wrapper notifies at that moment.
    sink_peer.shutdown().await.expect("sink EOF");
    let notify_task = Arc::clone(&notify);
    let signal = PeerClosedSignal::from_future(
        PeerCloseKind::AfterPeerEof,
        Box::pin(async move {
            notify_task.notified().await;
        }),
    );
    let pump = tokio::spawn(async move {
        let mut signal = signal;
        copy_bidirectional_guarded(
            wrapped,
            pump_right,
            4096,
            None,
            Some((&mut signal, ChannelSide::Left)),
        )
        .await
    });
    let tail: Vec<u8> = (0..2048u32).map(|value| (value % 239) as u8).collect();
    let expected = tail.clone();
    let tail_task = tokio::spawn(async move {
        channel_peer.write_all(&tail).await.expect("write tail");
        channel_peer.shutdown().await.expect("peer EOF");
        channel_peer
    });
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        !pump.is_finished(),
        "graceful drain keeps waiting for the paused sink"
    );
    let mut received = Vec::new();
    let mut chunk = [0u8; 256];
    loop {
        let read = tokio::time::timeout(Duration::from_secs(2), sink_peer.read(&mut chunk))
            .await
            .expect("sink read bound")
            .expect("sink read");
        if read == 0 {
            break;
        }
        received.extend_from_slice(&chunk[..read]);
    }
    assert_eq!(received, expected);
    let outcome = tokio::time::timeout(Duration::from_secs(2), pump)
        .await
        .expect("pump bound")
        .expect("pump join");
    assert_eq!(
        outcome,
        CopyOutcome::Completed {
            left_to_right: 2048,
            right_to_left: 0,
        }
    );
    let _ = tokio::time::timeout(Duration::from_secs(2), tail_task).await;
}

#[tokio::test]
async fn copy_owner_side_after_both_eof_close_without_completion_marker_aborts() {
    // R6 counterexample: peer sent EOF (channel peer wrote its tail then
    // half-closed), the owner also sent its own EOF (sink half-closed, so the
    // backward direction completed), and the owner is still draining delivered
    // bytes to a paused sink when the peer closes. Without the negotiated
    // completion marker the close must abort immediately instead of draining
    // forever.
    let (mut channel_peer, pump_left) = tokio::io::duplex(8 * 1024);
    let (pump_right, mut sink_peer) = tokio::io::duplex(64);
    // Sink half-closes its write side: owner backward direction ends and sends
    // its own channel EOF (local_channel_eof_sent becomes true).
    sink_peer.shutdown().await.expect("sink EOF");
    let (notify, mut signal) =
        peer_close_signal_with_completion(PeerCloseKind::AfterPeerEof, false);
    let pump = tokio::spawn(async move {
        copy_bidirectional_guarded(
            pump_left,
            pump_right,
            4096,
            None,
            Some((&mut signal, ChannelSide::Left)),
        )
        .await
    });
    let tail: Vec<u8> = (0..4096u32).map(|value| (value % 239) as u8).collect();
    channel_peer.write_all(&tail).await.expect("write tail");
    channel_peer.shutdown().await.expect("peer EOF");
    tokio::time::sleep(Duration::from_millis(80)).await;
    assert!(
        !pump.is_finished(),
        "forward is blocked writing the paused sink"
    );
    notify.notify_one();
    let started = std::time::Instant::now();
    let outcome = tokio::time::timeout(Duration::from_secs(2), pump)
        .await
        .expect("abort bound")
        .expect("pump join");
    assert!(
        matches!(outcome, CopyOutcome::Failed { .. }),
        "close without completion marker must fail closed, got {outcome:?}"
    );
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "must abort without draining, elapsed={:?}",
        started.elapsed()
    );
    drop(channel_peer);
    drop(sink_peer);
}

#[test]
fn completion_marker_send_failure_is_treated_as_aborted() {
    use super::entry::completed_after_marker;
    use nexcab_transport::TransportError;
    assert_eq!(
        completed_after_marker(Ok(()), 10, 20),
        EntryOutcome::Forwarded {
            uploaded: 10,
            downloaded: 20,
        }
    );
    assert_eq!(
        completed_after_marker(Err(TransportError::SessionClosed), 10, 20),
        EntryOutcome::Interrupted {
            uploaded: 10,
            downloaded: 20,
        }
    );
}

#[tokio::test]
async fn production_registry_disable_captures_and_cancels_tcp_without_manual_event() {
    let fixture = OwnerFixture::new(TcpLimits {
        revocation_grace: Duration::from_millis(40),
        ..TcpLimits::default()
    });
    fixture.registry.attach_tcp(&fixture.coord);
    let mut runtime = crate::tcp::runtime::TcpRuntime::start(
        &fixture.db,
        crate::config::TcpPool::default(),
        fixture.coord.clone(),
    )
    .await
    .unwrap();
    let upstream = EchoUpstream::start().await;
    fixture.set_inbound_grant(PEER_ID, GRANT);
    fixture.add_tcp_group("g", "webui-tcp", upstream.addr.port());
    fixture.coord.on_session_ready(PEER_ID, 1, &ready_tcp());
    let (mut peer, join) = spawn_owner(&fixture.coord, 1, ready_tcp(), "webui-tcp", GRANT);
    assert!(matches!(
        read_node_message(&mut peer).await.unwrap(),
        Some((NodeMessage::TcpAccept(_), _))
    ));
    assert_eq!(fixture.coord.in_flight(), 1);
    fixture.registry.set_enabled("g", false).unwrap();
    tokio::time::timeout(Duration::from_secs(1), join)
        .await
        .unwrap()
        .unwrap();
    assert_closed_without_frame(&mut peer).await;
    assert_resources_released(&fixture.coord);
    let (mut peer, join) = spawn_owner(&fixture.coord, 1, ready_tcp(), "webui-tcp", GRANT);
    assert_eq!(read_reject(&mut peer).await, ServiceRejectCode::NotFound);
    join.await.unwrap();
    runtime.shutdown().await;
}

#[tokio::test]
async fn production_repeated_grace_uses_one_scheduler_and_shutdown_joins_pending_timer() {
    let fixture = OwnerFixture::new(TcpLimits {
        revocation_grace: Duration::from_secs(60),
        ..TcpLimits::default()
    });
    let mut runtime = crate::tcp::runtime::TcpRuntime::start(
        &fixture.db,
        crate::config::TcpPool::default(),
        fixture.coord.clone(),
    )
    .await
    .unwrap();
    let task_id = runtime.grace_task_id().unwrap();
    let upstream = EchoUpstream::start().await;
    fixture.set_inbound_grant(PEER_ID, GRANT);
    fixture.add_tcp_group("g", "webui-tcp", upstream.addr.port());
    fixture.coord.on_session_ready(PEER_ID, 1, &ready_tcp());
    let (mut peer, join) = spawn_owner(&fixture.coord, 1, ready_tcp(), "webui-tcp", GRANT);
    assert!(matches!(
        read_node_message(&mut peer).await.unwrap(),
        Some((NodeMessage::TcpAccept(_), _))
    ));
    let t0 = Instant::now();
    let ids = fixture.coord.publish_entry_change("webui-tcp", t0);
    let deadline = fixture.coord.schedule_captured(&ids, t0).unwrap();
    for _ in 0..1000 {
        let later = t0 + Duration::from_secs(30);
        let ids = fixture.coord.publish_entry_change("webui-tcp", later);
        assert_eq!(fixture.coord.schedule_captured(&ids, later), Some(deadline));
    }
    assert_eq!(runtime.grace_task_id(), Some(task_id));
    assert_eq!(
        fixture.coord.next_grace_deadline().unwrap().into_std(),
        deadline
    );
    tokio::task::yield_now().await;
    tokio::time::timeout(Duration::from_millis(100), runtime.shutdown())
        .await
        .unwrap();
    assert!(runtime.grace_task_id().is_none());
    // The scheduler is joined while a real owner lease still has pending grace.
    assert_eq!(fixture.coord.in_flight(), 1);
    fixture.coord.on_session_closed(PEER_ID, 1);
    join.await.unwrap();
    assert_resources_released(&fixture.coord);
}

#[tokio::test]
async fn production_outbound_capture_is_local_and_old_grant_does_not_cancel_regrant() {
    let fixture = OwnerFixture::new(TcpLimits {
        revocation_grace: Duration::from_millis(20),
        ..TcpLimits::default()
    });
    let mut runtime = crate::tcp::runtime::TcpRuntime::start(
        &fixture.db,
        crate::config::TcpPool::default(),
        fixture.coord.clone(),
    )
    .await
    .unwrap();
    let (old_tx, mut old_cancel) = watch::channel(false);
    let (new_tx, new_cancel) = watch::channel(false);
    for (id, grant, generation, cancel) in [
        (1u64 << 63, GRANT, 1, old_tx),
        ((1u64 << 63) + 1, OTHER_GRANT, 2, new_tx),
    ] {
        fixture.coord.entry_tunnels.lock().unwrap().insert(
            id,
            super::EntryTunnelRecord {
                peer: PEER_ID.into(),
                entry_id: "tcp".into(),
                grant_id: grant.into(),
                generation,
                cancel,
                grace: None,
            },
        );
    }
    {
        let _lock = fixture.coord.lock_admission();
        let t0 = Instant::now();
        let ids = fixture
            .coord
            .publish_outbound_revocation_locked(PEER_ID, GRANT, t0);
        assert_eq!(ids, vec![1u64 << 63]);
        fixture.coord.schedule_captured(&ids, t0);
    }
    tokio::time::timeout(Duration::from_secs(1), old_cancel.changed())
        .await
        .unwrap()
        .unwrap();
    assert!(*old_cancel.borrow());
    assert!(!*new_cancel.borrow());
    assert_eq!(
        fixture
            .coord
            .invalidated_sources()
            .get(&(PEER_ID.into(), GRANT.into())),
        Some(&1)
    );
    fixture.coord.entry_tunnels.lock().unwrap().clear();
    runtime.shutdown().await;
}

#[tokio::test]
async fn production_projection_removal_captures_only_removed_entry() {
    let fixture = OwnerFixture::new(TcpLimits::default());
    for (id, entry) in [(1u64 << 63, "removed"), ((1u64 << 63) + 1, "retained")] {
        let (cancel, _) = watch::channel(false);
        fixture.coord.entry_tunnels.lock().unwrap().insert(
            id,
            super::EntryTunnelRecord {
                peer: PEER_ID.into(),
                entry_id: entry.into(),
                grant_id: GRANT.into(),
                generation: 1,
                cancel,
                grace: None,
            },
        );
    }
    {
        let _lock = fixture.coord.lock_admission();
        fixture
            .coord
            .publish_remote_entries_locked(PEER_ID, GRANT, &["retained".into()]);
    }
    let entries = fixture.coord.entry_tunnels.lock().unwrap();
    assert!(entries.get(&(1u64 << 63)).unwrap().grace.is_some());
    assert!(entries.get(&((1u64 << 63) + 1)).unwrap().grace.is_none());
}

#[tokio::test]
async fn production_registry_metadata_and_upstream_change_preserve_existing_tunnel() {
    let fixture = OwnerFixture::new(TcpLimits::default());
    fixture.registry.attach_tcp(&fixture.coord);
    let upstream = EchoUpstream::start().await;
    fixture.set_inbound_grant(PEER_ID, GRANT);
    fixture.add_tcp_group("g", "webui-tcp", upstream.addr.port());
    fixture.coord.on_session_ready(PEER_ID, 1, &ready_tcp());
    let (mut peer, join) = spawn_owner(&fixture.coord, 1, ready_tcp(), "webui-tcp", GRANT);
    assert!(matches!(
        read_node_message(&mut peer).await.unwrap(),
        Some((NodeMessage::TcpAccept(_), _))
    ));
    fixture
        .registry
        .update_group(
            "g",
            &tcp_group_toml("webui-tcp", "shared", 9).replace("Group", "Renamed"),
        )
        .unwrap();
    assert!(fixture.coord.next_grace_deadline().is_none());
    peer.write_all(b"still alive").await.unwrap();
    let mut bytes = [0; 11];
    tokio::time::timeout(Duration::from_secs(1), peer.read_exact(&mut bytes))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&bytes, b"still alive");
    fixture.coord.on_session_closed(PEER_ID, 1);
    join.await.unwrap();
    assert_resources_released(&fixture.coord);
}

#[tokio::test]
async fn production_old_mapping_revision_is_refused_before_session_or_payload() {
    let fixture = OwnerFixture::new(TcpLimits::default());
    let key = super::MappingKey::for_grant(PEER_ID, "tcp", GRANT);
    let stamp = fixture.coord.mapping_revision(&key);
    {
        let _lock = fixture.coord.lock_admission();
        fixture
            .coord
            .publish_outbound_revocation_locked(PEER_ID, GRANT, Instant::now());
    }
    let (client, mut app) = tokio::io::duplex(16);
    let outcome = fixture
        .coord
        .clone()
        .serve_local_connection_at_revision(key.clone(), stamp, client)
        .await;
    assert_eq!(outcome, EntryOutcome::Denied(EntryDenial::MappingInactive));
    assert_eq!(app.read(&mut [0]).await.unwrap(), 0);
    let stamp = fixture.coord.mapping_revision(&key);
    {
        let _lock = fixture.coord.lock_admission();
        fixture
            .coord
            .invalidate_remote_entries_locked(PEER_ID, GRANT, &["tcp".into()]);
    }
    let (client, _) = tokio::io::duplex(16);
    let outcome = fixture
        .coord
        .clone()
        .serve_local_connection_at_revision(key.clone(), stamp, client)
        .await;
    assert_eq!(outcome, EntryOutcome::Denied(EntryDenial::MappingInactive));
    assert_eq!(fixture.coord.invalidated_entries().get(&key), Some(&1));
}

#[tokio::test]
async fn old_listener_and_redirect_stay_closed_when_directory_removal_and_reappearance_merge() {
    let fixture = OwnerFixture::new(TcpLimits::default());
    fixture.add_tcp_group("g", "webui-tcp", 9);
    let directory = &fixture.coord.directory_sync;
    directory.attach_tcp(&fixture.coord).expect("attach TCP");
    set_relation(&fixture.db, PEER_ID, "outbound", GRANT);
    directory.on_session_ready(PEER_ID, 1);
    let mut update = nexcab_protocol::message::DirectoryUpdate {
        node_id: PEER_ID.into(),
        node_name: "Peer".into(),
        version: 1,
        grant_id: Some(GRANT.into()),
        entries: crate::directory_sync::shared_entries(&fixture.registry.current_snapshot()),
    };
    directory
        .apply_snapshot(PEER_ID, 1, GRANT, &update)
        .unwrap();
    let candidate = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = candidate.local_addr().unwrap().port();
    drop(candidate);
    let pool = crate::config::TcpPool {
        start: port,
        end: port,
    };
    let connection = Connection::open(&fixture.db).unwrap();
    connection.execute(
        "INSERT INTO tcp_mappings(source_node_id, entry_id, grant_id, assigned_port, mode, state, last_error, updated_at)
         VALUES (?1, 'webui-tcp', ?2, ?3, 'manual', 'active', NULL, 0)",
        params![PEER_ID, GRANT, port],
    ).unwrap();
    fixture.coord.on_session_ready(PEER_ID, 1, &ready_tcp());
    let mut runtime =
        crate::tcp::runtime::TcpRuntime::start(&fixture.db, pool, fixture.coord.clone())
            .await
            .unwrap();
    assert_eq!(
        fixture
            .coord
            .redirect_gate(PEER_ID, "webui-tcp", true, GRANT, port),
        Ok(())
    );
    let entries = std::mem::take(&mut update.entries);
    update.version = 2;
    directory
        .apply_snapshot(PEER_ID, 1, GRANT, &update)
        .unwrap();
    update.version = 3;
    update.entries = entries;
    directory
        .apply_snapshot(PEER_ID, 1, GRANT, &update)
        .unwrap();
    let key = super::MappingKey::for_grant(PEER_ID, "webui-tcp", GRANT);
    assert_eq!(fixture.coord.mapping_revision(&key), (0, 1));
    assert_eq!(
        fixture
            .coord
            .redirect_gate(PEER_ID, "webui-tcp", true, GRANT, port),
        Err(EntryDenial::MappingInactive),
    );
    let old = crate::tcp::mapping::load_mapping(&connection, PEER_ID, "webui-tcp")
        .unwrap()
        .unwrap();
    assert_eq!(old.mode, crate::tcp::mapping::MappingMode::Manual);
    runtime.refresh().await.unwrap();
    let current = crate::tcp::mapping::load_mapping(&connection, PEER_ID, "webui-tcp")
        .unwrap()
        .unwrap();
    assert_eq!(current.mode, crate::tcp::mapping::MappingMode::Auto);
    assert_eq!(
        fixture
            .coord
            .redirect_gate(PEER_ID, "webui-tcp", true, GRANT, port),
        Ok(())
    );
    runtime.shutdown().await;
}
