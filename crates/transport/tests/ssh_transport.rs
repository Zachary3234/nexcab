//! Integration tests for the CAB-003 SSH transport prototype.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nexcab_transport::{
    ClientConfig, INCOMING_STREAM_QUEUE, NodeKeypair, ServerConfig, TransportError,
    TransportListener, TransportSession, TransportStream, dial,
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
        Err(TransportError::Ssh(russh::Error::UnknownKey)) => {}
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
