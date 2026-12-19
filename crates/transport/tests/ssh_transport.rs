//! Integration tests for the SSH transport prototype.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nexcab_transport::{
    ChannelPeerState, ClientConfig, INCOMING_STREAM_QUEUE, NodeKeypair, ServerConfig,
    TransportError, TransportListener, TransportSession, TransportStream, dial,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

const IO_TIMEOUT: Duration = Duration::from_secs(15);

fn loopback() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

async fn listener_with_keys(
    server_key: &NodeKeypair,
    client_keys: &[&NodeKeypair],
) -> TransportListener {
    TransportListener::bind(
        loopback(),
        ServerConfig::new(
            server_key.private_key().clone(),
            client_keys
                .iter()
                .map(|key| key.public_key().clone())
                .collect(),
        ),
    )
    .await
    .unwrap()
}

async fn establish(
    server_key: &NodeKeypair,
    client_key: &NodeKeypair,
) -> (TransportListener, TransportSession, TransportSession) {
    let listener = listener_with_keys(server_key, &[client_key]).await;
    let addr = listener.local_addr().unwrap();
    let config = ClientConfig::new(
        client_key.private_key().clone(),
        server_key.public_key().clone(),
    );
    let (client_result, server_result) = tokio::join!(dial(addr, config), listener.accept());
    (listener, client_result.unwrap(), server_result.unwrap())
}

async fn echo_loop(mut stream: TransportStream) {
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf).await {
            Ok(0) => break,
            Ok(n) => {
                if stream.write_all(&buf[..n]).await.is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

async fn wait_until(mut condition: impl FnMut() -> bool, label: &str) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !condition() {
        assert!(Instant::now() < deadline, "timed out waiting for {label}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn roundtrip(stream: &mut TransportStream, payload: &[u8]) {
    roundtrip_within(stream, payload, IO_TIMEOUT).await;
}

async fn roundtrip_within(stream: &mut TransportStream, payload: &[u8], bound: Duration) {
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    timeout(bound, stream.read_exact(&mut buf))
        .await
        .expect("roundtrip timed out")
        .unwrap();
    assert_eq!(buf, payload);
}

/// Reads the SSH identification line sent by the peer.
async fn read_ssh_id_line(stream: &mut TcpStream) -> String {
    let mut line = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let read = timeout(IO_TIMEOUT, stream.read(&mut byte))
            .await
            .expect("timed out reading SSH identification")
            .unwrap();
        if read == 0 {
            break;
        }
        line.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
    }
    String::from_utf8_lossy(&line).trim_end().to_owned()
}

/// Reads until EOF and returns how long the peer took to observe the close.
async fn wait_for_peer_eof(stream: &mut TcpStream, bound: Duration) -> Duration {
    let started = Instant::now();
    let deadline = started + bound;
    let mut buf = [0u8; 256];
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        let read = timeout(remaining, stream.read(&mut buf))
            .await
            .expect("peer did not observe connection close in time")
            .unwrap();
        if read == 0 {
            return started.elapsed();
        }
    }
}

/// Spawns a TCP peer that sends an SSH version line and then stays silent,
/// returning the address and the task that yields the connection plus the
/// client identification line it received.
async fn silent_version_peer() -> (SocketAddr, tokio::task::JoinHandle<(TcpStream, String)>) {
    let listener = TcpListener::bind(loopback()).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let (mut connection, _) = listener.accept().await.unwrap();
        connection
            .write_all(b"SSH-2.0-SilentVersionPeer\r\n")
            .await
            .unwrap();
        let client_id = read_ssh_id_line(&mut connection).await;
        (connection, client_id)
    });
    (addr, peer)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_connection_carries_concurrent_streams_opened_by_both_sides() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let (listener, client, server) = establish(&server_key, &client_key).await;
    let mut client = client;
    let mut server = server;

    assert_eq!(listener.accepted_connections(), 1);
    assert!(!client.is_closed());
    assert!(!server.is_closed());

    let (client_a, client_b, server_a, server_b) = tokio::join!(
        client.open_stream(),
        client.open_stream(),
        server.open_stream(),
        server.open_stream(),
    );
    let mut client_a = client_a.unwrap();
    let mut client_b = client_b.unwrap();
    let mut server_a = server_a.unwrap();
    let mut server_b = server_b.unwrap();

    let server_peer_a = timeout(IO_TIMEOUT, server.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let server_peer_b = timeout(IO_TIMEOUT, server.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let client_peer_a = timeout(IO_TIMEOUT, client.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let client_peer_b = timeout(IO_TIMEOUT, client.accept_stream())
        .await
        .unwrap()
        .unwrap();

    let echo_a = tokio::spawn(echo_loop(server_peer_a));
    let echo_b = tokio::spawn(echo_loop(server_peer_b));
    let echo_c = tokio::spawn(echo_loop(client_peer_a));
    let echo_d = tokio::spawn(echo_loop(client_peer_b));

    let payload_a = b"client-stream-a/".repeat(64);
    let payload_b = b"client-stream-b/".repeat(64);
    let payload_c = b"server-stream-a/".repeat(64);
    let payload_d = b"server-stream-b/".repeat(64);
    tokio::join!(
        roundtrip(&mut client_a, &payload_a),
        roundtrip(&mut client_b, &payload_b),
        roundtrip(&mut server_a, &payload_c),
        roundtrip(&mut server_b, &payload_d),
    );

    assert_eq!(listener.accepted_connections(), 1);
    assert!(!client.is_closed());
    assert!(!server.is_closed());

    drop((client_a, client_b, server_a, server_b));
    timeout(IO_TIMEOUT, echo_a).await.unwrap().unwrap();
    timeout(IO_TIMEOUT, echo_b).await.unwrap().unwrap();
    timeout(IO_TIMEOUT, echo_c).await.unwrap().unwrap();
    timeout(IO_TIMEOUT, echo_d).await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn closing_one_stream_leaves_remaining_and_new_streams_usable() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let (listener, client, server) = establish(&server_key, &client_key).await;
    let mut client = client;
    let mut server = server;

    let mut client_one = client.open_stream().await.unwrap();
    let mut client_two = client.open_stream().await.unwrap();
    let mut server_one = server.open_stream().await.unwrap();

    let client_one_peer = server.accept_stream().await.unwrap();
    let client_two_peer = server.accept_stream().await.unwrap();
    let server_one_peer = client.accept_stream().await.unwrap();

    let one_echo = tokio::spawn(echo_loop(client_one_peer));
    let two_echo = tokio::spawn(echo_loop(client_two_peer));
    let three_echo = tokio::spawn(echo_loop(server_one_peer));

    tokio::join!(
        roundtrip(&mut client_one, b"stream-one"),
        roundtrip(&mut client_two, b"stream-two"),
        roundtrip(&mut server_one, b"stream-three"),
    );

    // Close one client-opened stream by sending EOF and dropping it.
    client_one.shutdown().await.unwrap();
    drop(client_one);
    timeout(IO_TIMEOUT, one_echo).await.unwrap().unwrap();

    // Remaining streams keep working after the close.
    tokio::join!(
        roundtrip(&mut client_two, b"stream-two-after-close"),
        roundtrip(&mut server_one, b"stream-three-after-close"),
    );

    // New streams can still be opened from both sides on the same connection.
    let mut client_three = client.open_stream().await.unwrap();
    let server_peer_new = server.accept_stream().await.unwrap();
    let client_three_echo = tokio::spawn(echo_loop(server_peer_new));
    roundtrip(&mut client_three, b"stream-four-after-close").await;

    let mut server_two = server.open_stream().await.unwrap();
    let client_peer_new = client.accept_stream().await.unwrap();
    let echo_peer_new = tokio::spawn(echo_loop(client_peer_new));
    roundtrip(&mut server_two, b"stream-five-after-close").await;

    // Closing a server-opened stream does not affect the other streams either.
    server_two.shutdown().await.unwrap();
    drop(server_two);
    timeout(IO_TIMEOUT, echo_peer_new).await.unwrap().unwrap();
    tokio::join!(
        roundtrip(&mut client_two, b"stream-two-after-both-closes"),
        roundtrip(&mut server_one, b"stream-three-after-both-closes"),
        roundtrip(&mut client_three, b"stream-four-after-both-closes"),
    );

    assert_eq!(listener.accepted_connections(), 1);
    assert!(!client.is_closed());
    assert!(!server.is_closed());

    drop((client_three, client_two, server_one));
    timeout(IO_TIMEOUT, two_echo).await.unwrap().unwrap();
    timeout(IO_TIMEOUT, three_echo).await.unwrap().unwrap();
    timeout(IO_TIMEOUT, client_three_echo)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_timing_follows_expected_sequence() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let listener = listener_with_keys(&server_key, &[&client_key]).await;
    let addr = listener.local_addr().unwrap();
    let config = ClientConfig::new(
        client_key.private_key().clone(),
        server_key.public_key().clone(),
    );

    let events = Mutex::new(Vec::<(&'static str, Duration)>::new());
    let started = Instant::now();
    let record = |name: &'static str| {
        events.lock().unwrap().push((name, started.elapsed()));
    };

    let (client_result, server_result) = tokio::join!(dial(addr, config), listener.accept());
    let mut client = client_result.unwrap();
    let mut server = server_result.unwrap();
    record("session.authenticated");

    let mut client_one = client.open_stream().await.unwrap();
    record("client.stream1.opened");
    let mut server_one = server.accept_stream().await.unwrap();
    record("server.stream1.accepted");

    let mut server_two = server.open_stream().await.unwrap();
    record("server.stream2.opened");
    let mut client_two = client.accept_stream().await.unwrap();
    record("client.stream2.accepted");

    client_one.write_all(b"alpha").await.unwrap();
    let mut request = [0u8; 5];
    server_one.read_exact(&mut request).await.unwrap();
    assert_eq!(&request, b"alpha");
    record("stream1.request.received_by_server");

    server_one.write_all(b"omega").await.unwrap();
    let mut response = [0u8; 5];
    client_one.read_exact(&mut response).await.unwrap();
    assert_eq!(&response, b"omega");
    record("stream1.response.received_by_client");

    client_one.shutdown().await.unwrap();
    record("stream1.eof_sent_by_client");
    let mut eof = [0u8; 1];
    let read = timeout(IO_TIMEOUT, server_one.read(&mut eof))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(read, 0);
    record("stream1.eof_observed_by_server");
    drop(client_one);
    drop(server_one);

    server_two.write_all(b"beta").await.unwrap();
    let mut second_request = [0u8; 4];
    client_two.read_exact(&mut second_request).await.unwrap();
    assert_eq!(&second_request, b"beta");
    client_two.write_all(b"gamma").await.unwrap();
    let mut second_response = [0u8; 5];
    server_two.read_exact(&mut second_response).await.unwrap();
    assert_eq!(&second_response, b"gamma");
    record("stream2.roundtrip_after_stream1_closed");

    let recorded = events.lock().unwrap();
    let names: Vec<&str> = recorded.iter().map(|(name, _)| *name).collect();
    let position = |name: &str| {
        names
            .iter()
            .position(|candidate| *candidate == name)
            .unwrap_or_else(|| panic!("missing event {name}"))
    };
    assert!(position("session.authenticated") < position("client.stream1.opened"));
    assert!(position("client.stream1.opened") < position("server.stream1.accepted"));
    assert!(position("server.stream2.opened") < position("client.stream2.accepted"));
    assert!(
        position("stream1.request.received_by_server")
            < position("stream1.response.received_by_client")
    );
    assert!(
        position("stream1.response.received_by_client") < position("stream1.eof_sent_by_client")
    );
    assert!(position("stream1.eof_sent_by_client") < position("stream1.eof_observed_by_server"));
    assert!(
        position("stream1.eof_observed_by_server")
            < position("stream2.roundtrip_after_stream1_closed")
    );
    for (name, at) in recorded.iter() {
        println!("{:>9.3} ms  {name}", at.as_secs_f64() * 1000.0);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn stream_transfers_payload_larger_than_initial_window() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let (_listener, client, server) = establish(&server_key, &client_key).await;
    let mut server = server;

    let client_stream = client.open_stream().await.unwrap();
    let server_stream = server.accept_stream().await.unwrap();
    let echo = tokio::spawn(echo_loop(server_stream));

    let payload: Vec<u8> = (0..3 * 1024 * 1024).map(|i| (i % 251) as u8).collect();
    let expected = payload.clone();
    let (mut reader, mut writer) = tokio::io::split(client_stream);
    let read_task = tokio::spawn(async move {
        let mut received = vec![0u8; expected.len()];
        reader.read_exact(&mut received).await.unwrap();
        assert_eq!(received, expected);
    });

    writer.write_all(&payload).await.unwrap();
    writer.flush().await.unwrap();
    timeout(IO_TIMEOUT, read_task).await.unwrap().unwrap();
    drop(writer);
    timeout(IO_TIMEOUT, echo).await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejects_client_key_not_authorized_by_server() {
    let server_key = NodeKeypair::generate().unwrap();
    let authorized_key = NodeKeypair::generate().unwrap();
    let rejected_key = NodeKeypair::generate().unwrap();
    let listener = listener_with_keys(&server_key, &[&authorized_key]).await;
    let addr = listener.local_addr().unwrap();
    let rejected_config = ClientConfig::new(
        rejected_key.private_key().clone(),
        server_key.public_key().clone(),
    );

    let (dial_result, accept_result) = tokio::join!(
        timeout(IO_TIMEOUT, dial(addr, rejected_config)),
        timeout(IO_TIMEOUT, listener.accept()),
    );
    assert!(matches!(
        dial_result.unwrap(),
        Err(TransportError::AuthenticationRejected)
    ));
    assert!(matches!(
        accept_result.unwrap(),
        Err(TransportError::HandshakeFailed)
    ));

    // The listener remains usable for an authorized peer.
    let authorized_config = ClientConfig::new(
        authorized_key.private_key().clone(),
        server_key.public_key().clone(),
    );
    let (client_result, server_result) = tokio::join!(
        timeout(IO_TIMEOUT, dial(addr, authorized_config)),
        timeout(IO_TIMEOUT, listener.accept()),
    );
    let client = client_result.unwrap().unwrap();
    let mut server = server_result.unwrap().unwrap();
    let mut client_stream = client.open_stream().await.unwrap();
    let server_stream = server.accept_stream().await.unwrap();
    let echo = tokio::spawn(echo_loop(server_stream));
    roundtrip(&mut client_stream, b"authorized-after-rejection").await;
    drop(client_stream);
    timeout(IO_TIMEOUT, echo).await.unwrap().unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rejects_server_key_not_pinned_by_client() {
    let server_key = NodeKeypair::generate().unwrap();
    let other_server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let listener = listener_with_keys(&server_key, &[&client_key]).await;
    let addr = listener.local_addr().unwrap();
    let config = ClientConfig::new(
        client_key.private_key().clone(),
        other_server_key.public_key().clone(),
    );

    let (dial_result, accept_result) = tokio::join!(
        timeout(IO_TIMEOUT, dial(addr, config)),
        timeout(IO_TIMEOUT, listener.accept()),
    );
    match dial_result.unwrap() {
        Err(TransportError::PinMismatch) => {}
        Err(other) => panic!("expected pinned host key rejection, got {other:?}"),
        Ok(_) => panic!("expected pinned host key rejection, got a session"),
    }
    assert!(accept_result.unwrap().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_timeout_bounds_stalled_peers() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let listener = TransportListener::bind(
        loopback(),
        ServerConfig::new(
            server_key.private_key().clone(),
            vec![client_key.public_key().clone()],
        )
        .with_handshake_timeout(Duration::from_millis(150)),
    )
    .await
    .unwrap();
    let addr = listener.local_addr().unwrap();

    // A TCP peer that never sends an SSH identification string.
    let mut stalled = TcpStream::connect(addr).await.unwrap();
    let started = Instant::now();
    let result = timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap();
    assert!(matches!(result, Err(TransportError::HandshakeTimeout)));
    assert!(started.elapsed() < Duration::from_secs(2));
    let closed = wait_for_peer_eof(&mut stalled, Duration::from_secs(2)).await;
    assert!(closed < Duration::from_secs(2));

    // A TCP server that accepts the connection and never speaks.
    let silent = TcpListener::bind(loopback()).await.unwrap();
    let silent_addr = silent.local_addr().unwrap();
    let silent_task = tokio::spawn(async move {
        let (_connection, _) = silent.accept().await.unwrap();
        tokio::time::sleep(Duration::from_millis(600)).await;
    });
    let config = ClientConfig::new(
        client_key.private_key().clone(),
        server_key.public_key().clone(),
    )
    .with_handshake_timeout(Duration::from_millis(150));
    let started = Instant::now();
    let result = timeout(Duration::from_secs(5), dial(silent_addr, config))
        .await
        .unwrap();
    assert!(matches!(result, Err(TransportError::HandshakeTimeout)));
    assert!(started.elapsed() < Duration::from_secs(2));
    drop(silent_task);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dial_timeout_after_version_exchange_closes_connection() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let (addr, peer) = silent_version_peer().await;
    let config = ClientConfig::new(
        client_key.private_key().clone(),
        server_key.public_key().clone(),
    )
    .with_handshake_timeout(Duration::from_millis(300));

    let started = Instant::now();
    let result = timeout(Duration::from_secs(5), dial(addr, config))
        .await
        .unwrap();
    assert!(matches!(result, Err(TransportError::HandshakeTimeout)));
    assert!(started.elapsed() >= Duration::from_millis(250));

    let (mut connection, client_id) = timeout(IO_TIMEOUT, peer).await.unwrap().unwrap();
    assert!(
        client_id.starts_with("SSH-2.0-"),
        "expected SSH version exchange before the timeout, got {client_id:?}"
    );
    let closed = wait_for_peer_eof(&mut connection, Duration::from_secs(2)).await;
    assert!(
        closed < Duration::from_secs(2),
        "peer observed close only after {closed:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_dial_closes_connection() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let (addr, peer) = silent_version_peer().await;
    // Keep the default handshake deadline so only the outer cancellation ends dial().
    let config = ClientConfig::new(
        client_key.private_key().clone(),
        server_key.public_key().clone(),
    );

    let result = timeout(Duration::from_millis(200), dial(addr, config)).await;
    assert!(result.is_err(), "dial unexpectedly completed before cancel");

    let (mut connection, client_id) = timeout(IO_TIMEOUT, peer).await.unwrap().unwrap();
    assert!(
        client_id.starts_with("SSH-2.0-"),
        "expected SSH version exchange before cancellation, got {client_id:?}"
    );
    let closed = wait_for_peer_eof(&mut connection, Duration::from_secs(2)).await;
    assert!(
        closed < Duration::from_secs(2),
        "peer observed close only after {closed:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_accept_closes_connection() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let listener = listener_with_keys(&server_key, &[&client_key]).await;
    let addr = listener.local_addr().unwrap();
    let peer = tokio::spawn(async move {
        let mut connection = TcpStream::connect(addr).await.unwrap();
        connection
            .write_all(b"SSH-2.0-CancelAcceptPeer\r\n")
            .await
            .unwrap();
        let mut buf = [0u8; 512];
        loop {
            let read = timeout(Duration::from_secs(3), connection.read(&mut buf))
                .await
                .expect("peer did not observe server close")
                .unwrap();
            if read == 0 {
                break;
            }
        }
    });

    let result = timeout(Duration::from_millis(200), listener.accept()).await;
    assert!(
        result.is_err(),
        "accept unexpectedly completed before cancel"
    );
    timeout(Duration::from_secs(3), peer)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dropping_session_closes_connection_for_peer() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let (listener, client, server) = establish(&server_key, &client_key).await;
    let mut server = server;

    let mut client_stream = client.open_stream().await.unwrap();
    let server_stream = server.accept_stream().await.unwrap();
    drop(server_stream);

    // Release the server session without calling close().
    drop(server);

    let deadline = Instant::now() + Duration::from_secs(2);
    while !client.is_closed() {
        assert!(
            Instant::now() < deadline,
            "client did not observe session close after server session was dropped"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    let mut buf = [0u8; 1];
    let read = timeout(Duration::from_secs(2), client_stream.read(&mut buf))
        .await
        .unwrap();
    assert!(matches!(read, Ok(0) | Err(_)));
    assert!(client.open_stream().await.is_err());
    assert_eq!(listener.accepted_connections(), 1);
}

#[cfg(target_os = "linux")]
fn open_descriptor_count() -> usize {
    std::fs::read_dir("/proc/self/fd").unwrap().count()
}

#[cfg(target_os = "linux")]
async fn silent_dial_failure(server_key: &NodeKeypair, client_key: &NodeKeypair) {
    let (addr, peer) = silent_version_peer().await;
    let config = ClientConfig::new(
        client_key.private_key().clone(),
        server_key.public_key().clone(),
    )
    .with_handshake_timeout(Duration::from_millis(150));
    let result = timeout(Duration::from_secs(5), dial(addr, config))
        .await
        .unwrap();
    assert!(matches!(result, Err(TransportError::HandshakeTimeout)));
    let (mut connection, client_id) = timeout(IO_TIMEOUT, peer).await.unwrap().unwrap();
    assert!(client_id.starts_with("SSH-2.0-"));
    let closed = wait_for_peer_eof(&mut connection, Duration::from_secs(2)).await;
    assert!(closed < Duration::from_secs(2));
}

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn repeated_failed_dials_release_connections() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();

    // Warm up the runtime and lazy descriptors before taking the baseline.
    silent_dial_failure(&server_key, &client_key).await;
    let baseline = open_descriptor_count();
    for _ in 0..5 {
        silent_dial_failure(&server_key, &client_key).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let after = open_descriptor_count();
    assert!(
        after <= baseline + 1,
        "failed dials leaked descriptors: baseline {baseline}, after {after}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn full_incoming_queues_isolate_excess_channels_and_keep_existing_streams_working() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let (listener, client, server) = establish(&server_key, &client_key).await;
    let mut client = client;
    let mut server = server;

    // Existing streams opened before saturation, each with a peer echo task.
    let mut client_keep = client.open_stream().await.unwrap();
    let server_keep_peer = server.accept_stream().await.unwrap();
    let client_keep_echo = tokio::spawn(echo_loop(server_keep_peer));

    let mut server_keep = server.open_stream().await.unwrap();
    let client_keep_peer = client.accept_stream().await.unwrap();
    let server_keep_echo = tokio::spawn(echo_loop(client_keep_peer));

    // Saturate the server's incoming queue with client-opened streams.
    let mut client_queued = Vec::new();
    for _ in 0..INCOMING_STREAM_QUEUE {
        client_queued.push(client.open_stream().await.unwrap());
    }
    // The excess channel is rejected with CHANNEL_OPEN_FAILURE.
    let rejected = timeout(Duration::from_secs(2), client.open_stream())
        .await
        .unwrap();
    match rejected {
        Err(TransportError::Ssh(russh::Error::ChannelOpenFailure(
            russh::ChannelOpenFailure::AdministrativelyProhibited,
        ))) => {}
        Err(other) => panic!("expected channel open failure, got {other:?}"),
        Ok(_) => panic!("expected channel open failure, got a stream"),
    }

    // Saturate the client's incoming queue with server-opened streams.
    let mut server_queued = Vec::new();
    for _ in 0..INCOMING_STREAM_QUEUE {
        server_queued.push(server.open_stream().await.unwrap());
    }
    // russh confirms server-initiated channels before the client callback, so
    // the excess channel is closed immediately instead of blocking.
    let mut excess = timeout(Duration::from_secs(2), server.open_stream())
        .await
        .unwrap()
        .unwrap();
    let mut excess_buf = [0u8; 1];
    match timeout(Duration::from_secs(2), excess.read(&mut excess_buf)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(_)) => panic!("excess channel unexpectedly delivered data"),
        Err(_) => panic!("excess channel was not closed while the incoming queue was full"),
    }

    // Both queues are now full; existing streams must stay usable in both
    // directions within a bounded time.
    roundtrip_within(
        &mut client_keep,
        b"client-keep-while-full",
        Duration::from_secs(2),
    )
    .await;
    roundtrip_within(
        &mut server_keep,
        b"server-keep-while-full",
        Duration::from_secs(2),
    )
    .await;

    // Closing an existing stream works while queues are full and leaves the
    // other existing stream usable.
    client_keep.shutdown().await.unwrap();
    drop(client_keep);
    timeout(Duration::from_secs(2), client_keep_echo)
        .await
        .unwrap()
        .unwrap();
    roundtrip_within(
        &mut server_keep,
        b"server-keep-after-client-close",
        Duration::from_secs(2),
    )
    .await;

    assert_eq!(listener.accepted_connections(), 1);
    assert!(!client.is_closed());
    assert!(!server.is_closed());

    // Drain both saturated queues, then confirm the queues recover.
    for index in 0..INCOMING_STREAM_QUEUE {
        let stream = timeout(Duration::from_secs(2), server.accept_stream())
            .await
            .unwrap_or_else(|_| panic!("missing queued server stream {index}"))
            .expect("server session ended");
        drop(stream);
    }
    for index in 0..INCOMING_STREAM_QUEUE {
        let stream = timeout(Duration::from_secs(2), client.accept_stream())
            .await
            .unwrap_or_else(|_| panic!("missing queued client stream {index}"))
            .expect("client session ended");
        drop(stream);
    }
    drop(client_queued);
    drop(server_queued);

    // After draining, new streams work in both directions again.
    let mut client_new = client.open_stream().await.unwrap();
    let server_new_peer = timeout(Duration::from_secs(2), server.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let client_new_echo = tokio::spawn(echo_loop(server_new_peer));
    roundtrip_within(
        &mut client_new,
        b"client-stream-after-queue-recovery",
        Duration::from_secs(2),
    )
    .await;
    client_new.shutdown().await.unwrap();
    drop(client_new);
    timeout(Duration::from_secs(2), client_new_echo)
        .await
        .unwrap()
        .unwrap();

    let mut server_new = server.open_stream().await.unwrap();
    let client_new_peer = timeout(Duration::from_secs(2), client.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let server_new_echo = tokio::spawn(echo_loop(client_new_peer));
    roundtrip_within(
        &mut server_new,
        b"server-stream-after-queue-recovery",
        Duration::from_secs(2),
    )
    .await;

    // The other pre-existing stream is still usable and can be closed.
    roundtrip_within(
        &mut server_keep,
        b"server-keep-after-recovery",
        Duration::from_secs(2),
    )
    .await;
    server_keep.shutdown().await.unwrap();
    drop(server_keep);
    timeout(Duration::from_secs(2), server_keep_echo)
        .await
        .unwrap()
        .unwrap();

    drop(server_new);
    timeout(Duration::from_secs(2), server_new_echo)
        .await
        .unwrap()
        .unwrap();

    assert_eq!(listener.accepted_connections(), 1);
    assert!(!client.is_closed());
    assert!(!server.is_closed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_close_watcher_distinguishes_half_close_from_full_close() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let (_listener, client_session, mut server_session) = establish(&server_key, &client_key).await;
    let mut client_stream = client_session.open_stream().await.unwrap();
    let mut server_stream = timeout(IO_TIMEOUT, server_session.accept_stream())
        .await
        .expect("accept bound")
        .expect("accepted stream");
    let watcher = server_stream.closed_watcher();
    assert_eq!(watcher.peer_state(), ChannelPeerState::Open);
    assert!(!watcher.is_closed());

    // Peer half-close (CHANNEL_EOF): server reads EOF but the watcher stays
    // pending and the reverse direction keeps working.
    client_stream.shutdown().await.unwrap();
    let mut buf = [0u8; 8];
    let read = timeout(IO_TIMEOUT, server_stream.read(&mut buf))
        .await
        .expect("eof bound")
        .unwrap();
    assert_eq!(read, 0);
    assert_eq!(watcher.peer_state(), ChannelPeerState::HalfClosed);
    assert!(!watcher.is_closed());
    assert!(
        timeout(Duration::from_millis(250), watcher.closed())
            .await
            .is_err(),
        "half-close must not resolve the full-close watcher"
    );
    server_stream.write_all(b"pong").await.unwrap();
    server_stream.flush().await.unwrap();
    let mut pong = [0u8; 4];
    timeout(IO_TIMEOUT, client_stream.read_exact(&mut pong))
        .await
        .expect("reverse transfer bound")
        .unwrap();
    assert_eq!(&pong, b"pong");

    // Peer full close (CHANNEL_CLOSE): the watcher resolves.
    drop(client_stream);
    timeout(IO_TIMEOUT, watcher.closed())
        .await
        .expect("full close must resolve the watcher");
    assert!(watcher.is_closed());
    assert_eq!(watcher.peer_state(), ChannelPeerState::Closed);

    // The SSH session and new channels stay usable after one full close.
    let mut next_client = client_session.open_stream().await.unwrap();
    let mut next_server = timeout(IO_TIMEOUT, server_session.accept_stream())
        .await
        .expect("next accept bound")
        .expect("next stream");
    next_client.write_all(b"after-close").await.unwrap();
    next_client.flush().await.unwrap();
    let mut got = [0u8; 11];
    timeout(IO_TIMEOUT, next_server.read_exact(&mut got))
        .await
        .expect("next stream bound")
        .unwrap();
    assert_eq!(&got, b"after-close");
}

async fn wait_records_baseline(client: &TransportSession, server: &TransportSession) {
    let deadline = Instant::now() + IO_TIMEOUT;
    loop {
        let client_records = client.tracked_channel_records();
        let server_records = server.tracked_channel_records();
        if client_records == 0 && server_records == 0 {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "channel records did not return to baseline: client={client_records} server={server_records}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_records_reclaim_across_switches_rejections_and_abrupt_disconnects() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let (_listener, client_session, mut server_session) = establish(&server_key, &client_key).await;
    assert_eq!(client_session.tracked_channel_records(), 0);
    assert_eq!(server_session.tracked_channel_records(), 0);

    // Continuous open/close with live watchers returns records to baseline.
    for round in 0..20 {
        let mut client_stream = client_session.open_stream().await.unwrap();
        let mut server_stream = timeout(IO_TIMEOUT, server_session.accept_stream())
            .await
            .expect("accept bound")
            .expect("accepted stream");
        let watcher = server_stream.closed_watcher();
        client_stream.write_all(b"ping").await.unwrap();
        client_stream.flush().await.unwrap();
        let mut payload = [0u8; 4];
        timeout(IO_TIMEOUT, server_stream.read_exact(&mut payload))
            .await
            .expect("roundtrip bound")
            .unwrap();
        assert_eq!(&payload, b"ping", "round {round}");
        drop(client_stream);
        drop(server_stream);
        timeout(IO_TIMEOUT, watcher.closed())
            .await
            .expect("watcher resolves on peer close");
        assert!(watcher.is_closed());
        drop(watcher);
        wait_records_baseline(&client_session, &server_session).await;
    }

    // Queue overflow rejections leave no channel records behind.
    let mut opened = Vec::new();
    for _ in 0..(INCOMING_STREAM_QUEUE + 8) {
        if let Ok(stream) = client_session.open_stream().await {
            opened.push(stream);
        }
    }
    while let Some(mut stream) = server_session.try_accept_stream() {
        let _ = stream.shutdown().await;
        drop(stream);
    }
    drop(opened);
    wait_records_baseline(&client_session, &server_session).await;

    // Active side observes abrupt passive session loss: the watcher resolves
    // through the client handler drop (session end close_all), not polling.
    let mut client_stream = client_session.open_stream().await.unwrap();
    let server_stream = timeout(IO_TIMEOUT, server_session.accept_stream())
        .await
        .expect("accept bound")
        .expect("accepted stream");
    let active_watcher = client_stream.closed_watcher();
    assert_eq!(active_watcher.peer_state(), ChannelPeerState::Open);
    drop(server_stream);
    drop(server_session);
    timeout(IO_TIMEOUT, active_watcher.closed())
        .await
        .expect("active side must observe abrupt session loss");
    assert!(active_watcher.is_closed());
    let mut sink = [0u8; 8];
    let _ = timeout(IO_TIMEOUT, client_stream.read(&mut sink))
        .await
        .expect("active stream read must not hang after session loss");
    drop(client_stream);
    drop(active_watcher);
    let deadline = Instant::now() + IO_TIMEOUT;
    while client_session.tracked_channel_records() != 0 {
        assert!(
            Instant::now() < deadline,
            "client records leaked after session loss: {}",
            client_session.tracked_channel_records()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Passive side observes abrupt active session loss and reclaims records.
    let (_listener2, client_session2, mut server_session2) =
        establish(&server_key, &client_key).await;
    let _client_stream2 = client_session2.open_stream().await.unwrap();
    let server_stream2 = timeout(IO_TIMEOUT, server_session2.accept_stream())
        .await
        .expect("accept bound")
        .expect("accepted stream");
    let passive_watcher = server_stream2.closed_watcher();
    drop(client_session2);
    timeout(IO_TIMEOUT, passive_watcher.closed())
        .await
        .expect("passive side must observe abrupt session loss");
    assert!(passive_watcher.is_closed());
    drop(server_stream2);
    drop(passive_watcher);
    let deadline = Instant::now() + IO_TIMEOUT;
    while server_session2.tracked_channel_records() != 0 {
        assert!(
            Instant::now() < deadline,
            "server records leaked after session loss: {}",
            server_session2.tracked_channel_records()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn channel_callbacks_race_with_last_reference_release_and_session_stays_usable() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let (_listener, client_session, mut server_session) = establish(&server_key, &client_key).await;
    for round in 0..25u32 {
        let mut client_stream = client_session.open_stream().await.unwrap();
        let mut server_stream = timeout(IO_TIMEOUT, server_session.accept_stream())
            .await
            .expect("accept bound")
            .expect("accepted stream");
        let client_watcher = client_stream.closed_watcher();
        let server_watcher = server_stream.closed_watcher();
        client_stream.write_all(b"ping").await.unwrap();
        client_stream.flush().await.unwrap();
        let mut payload = [0u8; 4];
        timeout(IO_TIMEOUT, server_stream.read_exact(&mut payload))
            .await
            .expect("roundtrip bound")
            .unwrap();
        assert_eq!(&payload, b"ping", "round {round}");
        // Drop the peer stream (triggering the close callback on the other
        // side) while the local side releases its stream and watchers: the
        // callback races with the last strong reference release.
        drop(server_stream);
        drop(server_watcher);
        drop(client_stream);
        drop(client_watcher);
        wait_records_baseline(&client_session, &server_session).await;
    }
    // The same session stays usable: a fresh channel still round-trips.
    let mut client_stream = client_session.open_stream().await.unwrap();
    let mut server_stream = timeout(IO_TIMEOUT, server_session.accept_stream())
        .await
        .expect("accept bound")
        .expect("accepted stream");
    client_stream.write_all(b"after-race").await.unwrap();
    client_stream.flush().await.unwrap();
    let mut payload = [0u8; 10];
    timeout(IO_TIMEOUT, server_stream.read_exact(&mut payload))
        .await
        .expect("final roundtrip bound")
        .unwrap();
    assert_eq!(&payload, b"after-race");
    drop(client_stream);
    drop(server_stream);
    wait_records_baseline(&client_session, &server_session).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completion_marker_orders_after_eof_before_close_in_both_ssh_roles() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let (_listener, mut client, server) = establish(&server_key, &client_key).await;
    let mut server = server;

    // Role 1: entry is the SSH client (dialer) -> standard "signal" request.
    let mut client_stream = client.open_stream().await.unwrap();
    let mut server_stream = timeout(IO_TIMEOUT, server.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let server_watch = server_stream.closed_watcher();
    client_stream.write_all(b"payload").await.unwrap();
    client_stream.shutdown().await.unwrap();
    let mut got = [0u8; 7];
    timeout(IO_TIMEOUT, server_stream.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"payload");
    let mut eof = [0u8; 1];
    assert_eq!(
        timeout(IO_TIMEOUT, server_stream.read(&mut eof))
            .await
            .unwrap()
            .unwrap(),
        0,
        "peer EOF must reach the raw read side with no marker bytes"
    );
    wait_until(|| server_watch.peer_eof_seen(), "client-role peer EOF").await;
    assert!(
        !server_watch.peer_completion_confirmed(),
        "EOF alone must not confirm completion before the marker arrives"
    );
    assert!(!server_watch.is_closed());
    client_stream.send_completion_marker().await.unwrap();
    wait_until(
        || server_watch.peer_completion_confirmed(),
        "client-role completion marker",
    )
    .await;
    assert!(!server_watch.is_closed(), "marker must precede CLOSE");
    drop(client_stream);
    timeout(IO_TIMEOUT, server_watch.closed()).await.unwrap();
    assert!(server_watch.peer_eof_seen());
    assert!(server_watch.peer_completion_confirmed());
    assert!(server_watch.is_closed());
    drop(server_stream);

    // Role 2: entry is the SSH server (accepted side) -> standard
    // "exit-status" request. Same session stays usable.
    let mut server_stream = server.open_stream().await.unwrap();
    let mut client_stream = timeout(IO_TIMEOUT, client.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let client_watch = client_stream.closed_watcher();
    server_stream.write_all(b"reply").await.unwrap();
    server_stream.shutdown().await.unwrap();
    let mut got = [0u8; 5];
    timeout(IO_TIMEOUT, client_stream.read_exact(&mut got))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&got, b"reply");
    let mut eof = [0u8; 1];
    assert_eq!(
        timeout(IO_TIMEOUT, client_stream.read(&mut eof))
            .await
            .unwrap()
            .unwrap(),
        0,
        "server-role EOF must carry no marker bytes"
    );
    wait_until(|| client_watch.peer_eof_seen(), "server-role peer EOF").await;
    assert!(!client_watch.peer_completion_confirmed());
    server_stream.send_completion_marker().await.unwrap();
    wait_until(
        || client_watch.peer_completion_confirmed(),
        "server-role completion marker",
    )
    .await;
    assert!(!client_watch.is_closed());
    drop(server_stream);
    timeout(IO_TIMEOUT, client_watch.closed()).await.unwrap();
    assert!(client_watch.peer_eof_seen());
    assert!(client_watch.peer_completion_confirmed());
    assert!(client_watch.is_closed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn early_and_other_channel_completion_markers_never_confirm_a_channel() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let (_listener, client, server) = establish(&server_key, &client_key).await;
    let mut server = server;

    // Early marker on channel A (before its EOF) is ignored even after A later
    // sends EOF and closes.
    let mut a_client = client.open_stream().await.unwrap();
    let a_server = timeout(IO_TIMEOUT, server.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let a_watch = a_server.closed_watcher();
    a_client.send_completion_marker().await.unwrap();
    a_client.shutdown().await.unwrap();
    drop(a_client);
    timeout(IO_TIMEOUT, a_watch.closed()).await.unwrap();
    assert!(a_watch.peer_eof_seen());
    assert!(
        !a_watch.peer_completion_confirmed(),
        "early marker before EOF must not confirm the channel"
    );
    drop(a_server);

    // Marker on channel B must not confirm channel A; A closes with EOF only
    // and remains unconfirmed while B is confirmed.
    let mut a_client = client.open_stream().await.unwrap();
    let a_server = timeout(IO_TIMEOUT, server.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let a_watch = a_server.closed_watcher();
    let mut b_client = client.open_stream().await.unwrap();
    let b_server = timeout(IO_TIMEOUT, server.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let b_watch = b_server.closed_watcher();
    b_client.shutdown().await.unwrap();
    b_client.send_completion_marker().await.unwrap();
    wait_until(
        || b_watch.peer_eof_seen() && b_watch.peer_completion_confirmed(),
        "channel B completion",
    )
    .await;
    a_client.shutdown().await.unwrap();
    drop(a_client);
    timeout(IO_TIMEOUT, a_watch.closed()).await.unwrap();
    assert!(a_watch.peer_eof_seen());
    assert!(
        !a_watch.peer_completion_confirmed(),
        "marker on another channel must never confirm channel A"
    );
    drop(b_client);
    timeout(IO_TIMEOUT, b_watch.closed()).await.unwrap();
    assert!(b_watch.peer_completion_confirmed());
    drop(a_server);
    drop(b_server);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completion_marker_and_close_queue_behind_undrained_data_probe() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let (_listener, client, server) = establish(&server_key, &client_key).await;
    let mut server = server;
    let mut sender = client.open_stream().await.unwrap();
    let mut receiver = timeout(IO_TIMEOUT, server.accept_stream())
        .await
        .unwrap()
        .unwrap();
    let watch = receiver.closed_watcher();
    let payload = vec![0x5au8; 4 * 1024 * 1024];
    let expected_len = payload.len();
    let send_task = tokio::spawn(async move {
        let started = Instant::now();
        sender.write_all(&payload).await.unwrap();
        sender.shutdown().await.unwrap();
        sender.send_completion_marker().await.unwrap();
        drop(sender);
        started.elapsed()
    });
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        !watch.peer_eof_seen(),
        "undrained backlog must keep EOF queued behind data"
    );
    assert!(!watch.peer_completion_confirmed());
    assert!(!watch.is_closed());
    let drain_started = Instant::now();
    let mut received = 0usize;
    let mut buffer = vec![0u8; 64 * 1024];
    loop {
        let read = timeout(IO_TIMEOUT, receiver.read(&mut buffer))
            .await
            .unwrap()
            .unwrap();
        if read == 0 {
            break;
        }
        received += read;
        if received > expected_len {
            break;
        }
    }
    let sender_elapsed = timeout(IO_TIMEOUT, send_task).await.unwrap().unwrap();
    timeout(IO_TIMEOUT, watch.closed()).await.unwrap();
    eprintln!(
        "PROBE r7 marker-after-drain received={received} sender_elapsed={sender_elapsed:?} drain_elapsed={:?} eof_seen={} completion={} closed={}",
        drain_started.elapsed(),
        watch.peer_eof_seen(),
        watch.peer_completion_confirmed(),
        watch.is_closed()
    );
    assert_eq!(received, expected_len);
    assert!(watch.peer_eof_seen());
    assert!(watch.peer_completion_confirmed());
    assert!(watch.is_closed());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn completion_marker_send_fails_after_session_closed() {
    let server_key = NodeKeypair::generate().unwrap();
    let client_key = NodeKeypair::generate().unwrap();
    let (_listener, client, mut server) = establish(&server_key, &client_key).await;
    let mut client_stream = client.open_stream().await.unwrap();
    let server_stream = timeout(IO_TIMEOUT, server.accept_stream())
        .await
        .unwrap()
        .unwrap();
    drop(server_stream);
    drop(server);
    let mut send_result = Ok(());
    for _ in 0..200 {
        send_result = client_stream.send_completion_marker().await;
        if send_result.is_err() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        send_result.is_err(),
        "marker send must fail after the session/channel closed"
    );
}
