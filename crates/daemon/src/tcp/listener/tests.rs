use std::io;
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::sync::{Arc, Mutex};

use super::*;

fn fake_error(kind: io::ErrorKind) -> io::Error {
    io::Error::new(kind, "fake bind error")
}

/// A bound loopback address recorded by a test fake, without the socket.
type AddressSlot = Arc<Mutex<Option<SocketAddr>>>;

#[test]
fn rejects_port_zero_without_touching_sockets() {
    let v4_calls: AddressSlot = Arc::new(Mutex::new(None));
    let v6_calls: AddressSlot = Arc::new(Mutex::new(None));
    let record_v4 = Arc::clone(&v4_calls);
    let record_v6 = Arc::clone(&v6_calls);
    let failure = bind_loopback_with(
        0,
        move |addr| {
            *record_v4.lock().expect("v4 recording") = Some(addr);
            Err(fake_error(io::ErrorKind::AddrInUse))
        },
        move |addr| {
            *record_v6.lock().expect("v6 recording") = Some(addr);
            Err(fake_error(io::ErrorKind::AddrInUse))
        },
    )
    .expect_err("port zero must be rejected");
    assert_eq!(failure.port, 0);
    assert_eq!(failure.kind, BindFailureKind::InvalidPort);
    assert!(v4_calls.lock().expect("v4 calls").is_none());
    assert!(v6_calls.lock().expect("v6 calls").is_none());

    assert_eq!(
        bind_loopback(0)
            .expect_err("public port zero rejection")
            .kind,
        BindFailureKind::InvalidPort
    );
}

#[test]
fn requests_only_loopback_addresses_and_classifies_v4_failure() {
    let v4_calls: AddressSlot = Arc::new(Mutex::new(None));
    let v6_calls: AddressSlot = Arc::new(Mutex::new(None));
    let record_v4 = Arc::clone(&v4_calls);
    let record_v6 = Arc::clone(&v6_calls);
    let failure = bind_loopback_with(
        4040,
        move |addr| {
            *record_v4.lock().expect("v4 recording") = Some(addr);
            Err(fake_error(io::ErrorKind::PermissionDenied))
        },
        move |addr| {
            *record_v6.lock().expect("v6 recording") = Some(addr);
            Err(fake_error(io::ErrorKind::Unsupported))
        },
    )
    .expect_err("IPv4 failure must fail the candidate");
    assert_eq!(failure.port, 4040);
    assert_eq!(
        failure.kind,
        BindFailureKind::Ipv4Unavailable {
            kind: io::ErrorKind::PermissionDenied
        }
    );
    assert_eq!(
        *v4_calls.lock().expect("v4 calls"),
        Some(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 4040))
    );
    assert!(
        v6_calls.lock().expect("v6 calls").is_none(),
        "IPv6 is probed only after IPv4 succeeds"
    );
}

#[test]
fn v6_family_unsupported_or_missing_keeps_ipv4_listener() {
    for kind in [io::ErrorKind::Unsupported, io::ErrorKind::AddrNotAvailable] {
        let v6_calls: AddressSlot = Arc::new(Mutex::new(None));
        let record_v6 = Arc::clone(&v6_calls);
        let bound = bind_loopback_with(
            5050,
            |_addr| StdTcpListener::bind(("127.0.0.1", 0)),
            move |addr| {
                *record_v6.lock().expect("v6 recording") = Some(addr);
                Err(fake_error(kind))
            },
        )
        .expect("IPv4-only bind must succeed");
        assert_eq!(bound.port(), 5050);
        assert!(!bound.has_ipv6());
        assert_eq!(
            *v6_calls.lock().expect("v6 calls"),
            Some(SocketAddr::new(IpAddr::V6(IPV6_LOOPBACK), 5050))
        );
        let local = bound.local_addrs().expect("local addresses");
        assert_eq!(local.len(), 1);
        assert!(local[0].ip().is_loopback());
        bound.release();
    }
}

#[test]
fn v6_address_in_use_releases_ipv4_socket_and_fails_candidate() {
    let bound_v4_port: Arc<Mutex<Option<u16>>> = Arc::new(Mutex::new(None));
    let record_v4 = Arc::clone(&bound_v4_port);
    let failure = bind_loopback_with(
        6060,
        move |_addr| {
            let listener = StdTcpListener::bind(("127.0.0.1", 0))?;
            *record_v4.lock().expect("v4 port recording") = Some(listener.local_addr()?.port());
            Ok(listener)
        },
        |_addr| Err(fake_error(io::ErrorKind::AddrInUse)),
    )
    .expect_err("IPv6 conflict must fail the candidate");
    assert_eq!(
        failure.kind,
        BindFailureKind::Ipv6InUse {
            kind: io::ErrorKind::AddrInUse
        }
    );
    let port = bound_v4_port
        .lock()
        .expect("recorded v4 port")
        .expect("IPv4 socket was bound before the IPv6 probe");
    let reclaimed = StdTcpListener::bind(("127.0.0.1", port))
        .expect("IPv4 socket must be closed when the IPv6 probe fails");
    drop(reclaimed);
}

#[test]
fn v6_unexpected_error_releases_ipv4_socket_conservatively() {
    let bound_v4_port: Arc<Mutex<Option<u16>>> = Arc::new(Mutex::new(None));
    let record_v4 = Arc::clone(&bound_v4_port);
    let failure = bind_loopback_with(
        7070,
        move |_addr| {
            let listener = StdTcpListener::bind(("127.0.0.1", 0))?;
            *record_v4.lock().expect("v4 port recording") = Some(listener.local_addr()?.port());
            Ok(listener)
        },
        |_addr| Err(fake_error(io::ErrorKind::PermissionDenied)),
    )
    .expect_err("unexpected IPv6 error must fail the candidate");
    assert_eq!(
        failure.kind,
        BindFailureKind::Ipv6Unavailable {
            kind: io::ErrorKind::PermissionDenied
        }
    );
    let port = bound_v4_port
        .lock()
        .expect("recorded v4 port")
        .expect("IPv4 socket was bound before the IPv6 probe");
    let reclaimed = StdTcpListener::bind(("127.0.0.1", port))
        .expect("IPv4 socket must be closed when the IPv6 probe fails");
    drop(reclaimed);
}

#[test]
fn real_occupied_ipv4_port_fails_and_recovers_after_release() {
    let blocker = StdTcpListener::bind(("127.0.0.1", 0)).expect("blocker bind");
    let port = blocker.local_addr().expect("blocker address").port();
    let failure = bind_loopback(port).expect_err("occupied port must fail");
    assert_eq!(failure.port, port);
    assert!(
        matches!(
            failure.kind,
            BindFailureKind::Ipv4Unavailable { kind } if kind == io::ErrorKind::AddrInUse
        ),
        "unexpected failure: {failure:?}"
    );
    assert!(
        StdTcpListener::bind(("127.0.0.1", port)).is_err(),
        "the occupying socket must be left untouched"
    );
    drop(blocker);
    let bound = bind_loopback(port).expect("released port must bind");
    assert_eq!(bound.port(), port);
    let local = bound.local_addrs().expect("local addresses");
    assert_eq!(
        local[0],
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
        "listener must bind 127.0.0.1:p"
    );
    assert!(
        local.iter().all(|addr| addr.ip().is_loopback()),
        "listener must never bind a wildcard address: {local:?}"
    );
    bound.release();
}

#[test]
fn dropped_handle_releases_port_immediately() {
    let blocker = StdTcpListener::bind(("127.0.0.1", 0)).expect("port probe");
    let port = blocker.local_addr().expect("probe address").port();
    drop(blocker);
    let bound = bind_loopback(port).expect("bind free port");
    bound.release();
    let reclaimed = bind_loopback(port).expect("released port must bind again");
    reclaimed.release();
}

#[test]
fn loopback_binder_delegates_to_bind_loopback() {
    let mut binder = LoopbackBinder;
    let zero = binder.bind(0).expect_err("port zero rejection");
    assert_eq!(zero.kind, BindFailureKind::InvalidPort);
    assert!(!zero.is_port_in_use());
    assert_eq!(zero.diagnostic_code(), "bind_failed");

    let blocker = StdTcpListener::bind(("127.0.0.1", 0)).expect("blocker bind");
    let port = blocker.local_addr().expect("blocker address").port();
    let failure = binder.bind(port).expect_err("occupied port rejection");
    assert!(matches!(
        failure.kind,
        BindFailureKind::Ipv4Unavailable { kind } if kind == io::ErrorKind::AddrInUse
    ));
    assert!(failure.is_port_in_use());
    assert_eq!(failure.diagnostic_code(), "port_in_use");
    drop(blocker);
    let bound = binder.bind(port).expect("released port binds");
    assert_eq!(bound.port(), port);
    bound.release();

    let rebound = binder
        .bind_loopback(port)
        .expect("PortBinder-shaped method delegates to the module binder");
    assert_eq!(rebound.port(), port);
    rebound.release();
}

#[test]
fn bind_failure_mapping_matches_two_value_mapping_contract() {
    let in_use = BindFailure {
        port: 4242,
        kind: BindFailureKind::Ipv4Unavailable {
            kind: io::ErrorKind::AddrInUse,
        },
    };
    assert!(in_use.is_port_in_use());
    assert_eq!(in_use.diagnostic_code(), "port_in_use");
    let v6_in_use = BindFailure {
        port: 4242,
        kind: BindFailureKind::Ipv6InUse {
            kind: io::ErrorKind::AddrInUse,
        },
    };
    assert!(v6_in_use.is_port_in_use());
    assert_eq!(v6_in_use.diagnostic_code(), "port_in_use");
    for kind in [
        BindFailureKind::InvalidPort,
        BindFailureKind::Ipv4Unavailable {
            kind: io::ErrorKind::PermissionDenied,
        },
        BindFailureKind::Ipv6Unavailable {
            kind: io::ErrorKind::PermissionDenied,
        },
    ] {
        let failure = BindFailure { port: 4242, kind };
        assert!(!failure.is_port_in_use());
        assert_eq!(failure.diagnostic_code(), "bind_failed");
    }
}

#[cfg(unix)]
#[test]
fn raw_os_error_codes_classify_family_and_conflict() {
    let unsupported = io::Error::from_raw_os_error(libc::EAFNOSUPPORT);
    assert!(is_family_unsupported(&unsupported));
    let not_available = io::Error::from_raw_os_error(libc::EADDRNOTAVAIL);
    assert!(is_family_unsupported(&not_available));
    let in_use = io::Error::from_raw_os_error(libc::EADDRINUSE);
    assert!(is_address_in_use(&in_use));
    assert!(!is_family_unsupported(&in_use));
    let denied = io::Error::from_raw_os_error(libc::EACCES);
    assert!(!is_family_unsupported(&denied));
    assert!(!is_address_in_use(&denied));
}
