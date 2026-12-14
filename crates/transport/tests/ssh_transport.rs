//! Integration tests for the CAB-003 SSH transport prototype.

use std::net::SocketAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use nexcab_transport::{
    ClientConfig, NodeKeypair, ServerConfig, TransportError, TransportListener, TransportSession,
    TransportStream, dial,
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
    stream.write_all(payload).await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    timeout(IO_TIMEOUT, stream.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf, payload);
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
    let _stalled = TcpStream::connect(addr).await.unwrap();
    let started = Instant::now();
    let result = timeout(Duration::from_secs(5), listener.accept())
        .await
        .unwrap();
    assert!(matches!(result, Err(TransportError::HandshakeTimeout)));
    assert!(started.elapsed() < Duration::from_secs(2));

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
