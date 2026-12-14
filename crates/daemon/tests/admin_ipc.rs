#![cfg(unix)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;

use nexcab_client::{AdminClient, AdminError};
use nexcab_daemon::admin::{AdminServer, ServeError};
use nexcab_platform::{AdminEndpoint, IpcError, IpcListener, IpcStream};
use nexcab_protocol::admin::{AdminDecodeError, AdminMessage};
use nexcab_protocol::frame::{FrameError, MAX_ADMIN_FRAME_BYTES, read_frame, write_frame};

struct TestDir {
    path: PathBuf,
}

impl TestDir {
    fn new(label: &str) -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "nexcab-admin-{}-{label}-{unique}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("create test directory");
        Self { path }
    }

    fn socket(&self) -> PathBuf {
        self.path.join("admin.sock")
    }
}

impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn serve_roundtrip(server: &AdminServer, endpoint: &AdminEndpoint, pings: usize) {
    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one());
        let mut client = AdminClient::connect(endpoint).expect("connect to admin server");
        for _ in 0..pings {
            client.ping().expect("ping admin server");
        }
        drop(client);
        let served = handle
            .join()
            .expect("server thread panicked")
            .expect("serve connection");
        assert_eq!(served, pings);
    });
}

#[test]
fn roundtrips_ping_over_unix_socket() {
    let dir = TestDir::new("roundtrip");
    let endpoint = AdminEndpoint::from_path(dir.socket());
    let server = AdminServer::bind(&endpoint).expect("bind admin server");
    assert_eq!(server.endpoint(), &endpoint);
    serve_roundtrip(&server, &endpoint, 2);
}

#[test]
fn sets_socket_and_directory_permissions_and_cleans_up() {
    let dir = TestDir::new("permissions");
    let runtime = dir.path.join("runtime");
    let endpoint = AdminEndpoint::from_path(runtime.join("admin.sock"));
    let server = AdminServer::bind(&endpoint).expect("bind admin server");

    let runtime_metadata = fs::symlink_metadata(&runtime).expect("runtime directory exists");
    assert_eq!(runtime_metadata.permissions().mode() & 0o777, 0o700);

    let socket_metadata =
        fs::symlink_metadata(endpoint.as_path()).expect("socket file exists after bind");
    assert_eq!(socket_metadata.permissions().mode() & 0o777, 0o600);

    drop(server);
    assert!(
        !endpoint.as_path().exists(),
        "socket file must be removed when the listener drops"
    );
}

#[test]
fn rejects_group_or_world_writable_parent_directory() {
    let dir = TestDir::new("insecure");
    let open_directory = dir.path.join("open");
    fs::create_dir(&open_directory).expect("create open directory");
    fs::set_permissions(&open_directory, fs::Permissions::from_mode(0o777))
        .expect("chmod open directory");
    let endpoint = AdminEndpoint::from_path(open_directory.join("admin.sock"));

    let outcome = AdminServer::bind(&endpoint);
    assert!(
        matches!(&outcome, Err(IpcError::InsecureDirectory(path)) if path == &open_directory),
        "unexpected bind outcome: {outcome:?}"
    );
    assert!(!endpoint.as_path().exists());
}

#[test]
fn rejects_second_listener_while_endpoint_is_live() {
    let dir = TestDir::new("in-use");
    let endpoint = AdminEndpoint::from_path(dir.socket());
    let _server = AdminServer::bind(&endpoint).expect("bind admin server");

    let outcome = IpcListener::bind(&endpoint);
    assert!(
        matches!(outcome, Err(IpcError::EndpointInUse)),
        "unexpected second bind outcome: {outcome:?}"
    );
}

#[test]
fn preserves_non_socket_file_at_endpoint() {
    let dir = TestDir::new("occupied");
    let endpoint = AdminEndpoint::from_path(dir.socket());
    fs::write(endpoint.as_path(), b"keep me").expect("write regular file");

    let bind_outcome = AdminServer::bind(&endpoint);
    assert!(
        matches!(&bind_outcome, Err(IpcError::EndpointOccupied(path)) if path == endpoint.as_path()),
        "unexpected bind outcome: {bind_outcome:?}"
    );
    let connect_outcome = AdminClient::connect(&endpoint);
    assert!(
        matches!(
            connect_outcome,
            Err(AdminError::Ipc(IpcError::EndpointOccupied(_)))
        ),
        "unexpected connect outcome: {connect_outcome:?}"
    );
    assert_eq!(
        fs::read(endpoint.as_path()).expect("read regular file"),
        b"keep me"
    );
}

#[test]
fn reports_not_running_when_no_server_is_bound() {
    let dir = TestDir::new("not-running");
    let endpoint = AdminEndpoint::from_path(dir.socket());

    let outcome = AdminClient::connect(&endpoint);
    assert!(
        matches!(outcome, Err(AdminError::Ipc(IpcError::NotRunning))),
        "unexpected connect outcome: {outcome:?}"
    );
}

#[test]
fn rejects_socket_path_longer_than_platform_limit() {
    let dir = TestDir::new("too-long");
    let long_name = format!("{}.sock", "a".repeat(120));
    let endpoint = AdminEndpoint::from_path(dir.path.join(long_name));

    let bind_outcome = AdminServer::bind(&endpoint);
    assert!(
        matches!(bind_outcome, Err(IpcError::EndpointPathTooLong)),
        "unexpected bind outcome: {bind_outcome:?}"
    );
    let connect_outcome = AdminClient::connect(&endpoint);
    assert!(
        matches!(
            connect_outcome,
            Err(AdminError::Ipc(IpcError::EndpointPathTooLong))
        ),
        "unexpected connect outcome: {connect_outcome:?}"
    );
}

#[test]
fn cleans_up_after_clean_restart() {
    let dir = TestDir::new("restart");
    let endpoint = AdminEndpoint::from_path(dir.socket());

    let first_server = AdminServer::bind(&endpoint).expect("bind first admin server");
    serve_roundtrip(&first_server, &endpoint, 1);
    drop(first_server);
    assert!(
        !endpoint.as_path().exists(),
        "clean shutdown must remove the socket file"
    );

    let second_server = AdminServer::bind(&endpoint).expect("bind second admin server");
    serve_roundtrip(&second_server, &endpoint, 1);
    drop(second_server);
    assert!(!endpoint.as_path().exists());
}

#[test]
fn replaces_stale_socket_after_crash_and_reports_restarted_server() {
    let dir = TestDir::new("stale");
    let endpoint = AdminEndpoint::from_path(dir.socket());

    // A dropped std listener leaves the socket file behind, simulating a crashed daemon.
    let crashed_listener =
        std::os::unix::net::UnixListener::bind(endpoint.as_path()).expect("bind crashed listener");
    drop(crashed_listener);
    assert!(
        endpoint.as_path().exists(),
        "stale socket file should remain after the simulated crash"
    );

    let not_running = AdminClient::connect(&endpoint);
    assert!(
        matches!(not_running, Err(AdminError::Ipc(IpcError::NotRunning))),
        "unexpected connect outcome on stale socket: {not_running:?}"
    );

    let server = AdminServer::bind(&endpoint).expect("bind over stale socket");
    serve_roundtrip(&server, &endpoint, 1);
    drop(server);
    assert!(!endpoint.as_path().exists());
}

#[test]
fn clean_disconnect_keeps_listener_usable() {
    let dir = TestDir::new("disconnect-clean");
    let endpoint = AdminEndpoint::from_path(dir.socket());
    let server = AdminServer::bind(&endpoint).expect("bind admin server");

    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one());
        let stream = IpcStream::connect(&endpoint).expect("connect");
        drop(stream);
        let served = handle
            .join()
            .expect("server thread panicked")
            .expect("clean disconnect");
        assert_eq!(served, 0);
    });

    serve_roundtrip(&server, &endpoint, 1);
}

#[test]
fn truncated_frame_is_reported_and_listener_stays_usable() {
    let dir = TestDir::new("disconnect-truncated");
    let endpoint = AdminEndpoint::from_path(dir.socket());
    let server = AdminServer::bind(&endpoint).expect("bind admin server");

    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one());
        let mut stream = IpcStream::connect(&endpoint).expect("connect");
        stream
            .write_all(&[0u8, 0u8])
            .expect("write partial frame header");
        drop(stream);
        let outcome = handle.join().expect("server thread panicked");
        assert!(
            matches!(outcome, Err(ServeError::Frame(FrameError::Truncated))),
            "unexpected serve outcome: {outcome:?}"
        );
    });

    serve_roundtrip(&server, &endpoint, 1);
}

#[test]
fn oversized_frame_is_rejected_and_listener_stays_usable() {
    let dir = TestDir::new("oversized");
    let endpoint = AdminEndpoint::from_path(dir.socket());
    let server = AdminServer::bind(&endpoint).expect("bind admin server");
    let declared = (MAX_ADMIN_FRAME_BYTES + 1) as u32;

    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one());
        let mut stream = IpcStream::connect(&endpoint).expect("connect");
        stream
            .write_all(&declared.to_be_bytes())
            .expect("write oversized frame header");
        drop(stream);
        let outcome = handle.join().expect("server thread panicked");
        assert!(
            matches!(
                outcome,
                Err(ServeError::Frame(FrameError::FrameTooLarge { length }))
                    if length == MAX_ADMIN_FRAME_BYTES + 1
            ),
            "unexpected serve outcome: {outcome:?}"
        );
    });

    serve_roundtrip(&server, &endpoint, 1);
}

#[test]
fn unknown_message_is_rejected_and_listener_stays_usable() {
    let dir = TestDir::new("unknown");
    let endpoint = AdminEndpoint::from_path(dir.socket());
    let server = AdminServer::bind(&endpoint).expect("bind admin server");
    let mut frame = Vec::new();
    write_frame(&mut frame, b"nope").expect("encode unknown message");

    thread::scope(|scope| {
        let handle = scope.spawn(|| server.serve_one());
        let mut stream = IpcStream::connect(&endpoint).expect("connect");
        stream.write_all(&frame).expect("write unknown frame");
        drop(stream);
        let outcome = handle.join().expect("server thread panicked");
        assert!(
            matches!(
                outcome,
                Err(ServeError::Decode(AdminDecodeError::UnknownMessage))
            ),
            "unexpected serve outcome: {outcome:?}"
        );
    });

    serve_roundtrip(&server, &endpoint, 1);
}

#[test]
fn client_reports_unexpected_response_message() {
    let dir = TestDir::new("unexpected-response");
    let endpoint = AdminEndpoint::from_path(dir.socket());

    thread::scope(|scope| {
        let listener =
            std::os::unix::net::UnixListener::bind(endpoint.as_path()).expect("bind fake server");
        scope.spawn(move || {
            let (mut stream, _address) = listener.accept().expect("accept client");
            let request = read_frame(&mut stream)
                .expect("read request frame")
                .expect("request frame present");
            assert_eq!(request, AdminMessage::Ping.encode());
            write_frame(&mut stream, AdminMessage::Ping.encode())
                .expect("write unexpected response");
        });

        let mut client = AdminClient::connect(&endpoint).expect("connect");
        let outcome = client.ping();
        assert!(
            matches!(
                outcome,
                Err(AdminError::UnexpectedMessage(AdminMessage::Ping))
            ),
            "unexpected ping outcome: {outcome:?}"
        );
    });
}

#[test]
fn client_decodes_connection_closed_between_exchanges() {
    let dir = TestDir::new("connection-closed");
    let endpoint = AdminEndpoint::from_path(dir.socket());

    thread::scope(|scope| {
        let listener =
            std::os::unix::net::UnixListener::bind(endpoint.as_path()).expect("bind fake server");
        scope.spawn(move || {
            let (mut stream, _address) = listener.accept().expect("accept client");
            let request = read_frame(&mut stream)
                .expect("read request frame")
                .expect("request frame present");
            assert_eq!(request, AdminMessage::Ping.encode());
            // Close the connection without sending a response.
        });

        let mut client = AdminClient::connect(&endpoint).expect("connect");
        let outcome = client.exchange(AdminMessage::Ping);
        assert!(
            matches!(outcome, Err(AdminError::ConnectionClosed)),
            "unexpected exchange outcome: {outcome:?}"
        );
    });
}
