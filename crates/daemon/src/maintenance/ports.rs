//! Bind-only checks for the two successive, never concurrent, listener plans.
use std::io;
use std::net::SocketAddr;

use nexcab_transport::{TransportError, enrollment::EnrollmentServer};
use socket2::{Domain, Protocol, Socket, Type};

use super::{Error, Result, config::Listeners, rejected};

pub(super) fn check(source: &Listeners, target: &Listeners, defer: bool) -> Result<()> {
    check_plan(source, "source", defer)?;
    if source != target {
        check_plan(target, "target", defer)?;
    }
    Ok(())
}

fn overlaps(left: SocketAddr, right: SocketAddr) -> bool {
    left.port() == right.port()
        && left.is_ipv4() == right.is_ipv4()
        && (left.ip() == right.ip() || left.ip().is_unspecified() || right.ip().is_unspecified())
}

// The gateway uses Tokio's standard TCP bind, including the host's IPv6
// default. Only the node listener forces independent IPv6-only sockets.
fn gateway_socket(address: SocketAddr) -> io::Result<Socket> {
    let socket = Socket::new(
        Domain::for_address(address),
        Type::STREAM,
        Some(Protocol::TCP),
    )?;
    #[cfg(unix)]
    socket.set_reuse_address(true)?;
    Ok(socket)
}

fn bind_failure(generation: &str, role: &str, field: &str, cause: &io::Error) -> Error {
    let reason = match cause.kind() {
        io::ErrorKind::AddrInUse => "occupied by another process",
        io::ErrorKind::AddrNotAvailable => "unavailable on this host",
        io::ErrorKind::PermissionDenied => "unavailable due to permissions or exclusive use",
        _ => "unavailable for binding",
    };
    rejected(format!(
        "preflight rejected: {role}-port-free: the {generation} {role} port configured by {field} is {reason}"
    ))
}

fn check_plan(listeners: &Listeners, generation: &str, defer: bool) -> Result<()> {
    let plan = listeners.node.bind_plan();
    let gateway = listeners.gateway;
    let gateway_error =
        |error: io::Error| bind_failure(generation, "gateway", "daemon.gateway", &error);
    // SO_REUSEADDR can allow overlapping bind-only sockets on Unix. Detect
    // impossible combinations even while a managed service holds the ports.
    for (i, &node) in plan.addresses.iter().enumerate() {
        if plan.addresses[..i]
            .iter()
            .any(|&other| overlaps(node, other))
        {
            return Err(rejected(format!(
                "preflight rejected: node-port-free: the {generation} daemon.listen addresses overlap on daemon.port"
            )));
        }
        if overlaps(node, gateway)
            || (gateway.is_ipv6()
                && gateway.ip().is_unspecified()
                && node.is_ipv4()
                && gateway.port() == node.port()
                && !gateway_socket(gateway)
                    .and_then(|s| s.only_v6())
                    .map_err(gateway_error)?)
        {
            return Err(rejected(format!(
                "preflight rejected: gateway-port-free: the {generation} node listener and daemon.gateway overlap"
            )));
        }
    }
    if defer {
        return Ok(());
    }
    EnrollmentServer::probe_addresses(&plan.addresses, plan.allow_family_fallback).map_err(
        |error| match error {
            TransportError::Io(cause) => {
                bind_failure(generation, "node", "daemon.port and daemon.listen", &cause)
            }
            _ => rejected("preflight rejected: node-port-free: invalid node listener plan"),
        },
    )?;
    gateway_socket(gateway)
        .and_then(|socket| socket.bind(&gateway.into()))
        .map_err(gateway_error)
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, TcpListener};

    use super::*;

    #[test]
    fn probe_detects_occupied_gateway_and_releases_all_sockets() {
        let loopback = IpAddr::V4(Ipv4Addr::LOCALHOST);
        for ip in [loopback, IpAddr::V6(Ipv6Addr::LOCALHOST)] {
            let gateway = match TcpListener::bind((ip, 0)) {
                Ok(socket) => socket,
                Err(_) if ip.is_ipv6() => continue,
                Err(error) => panic!("{error}"),
            };
            let node = TcpListener::bind((ip, 0)).unwrap();
            let node_address = node.local_addr().unwrap();
            let mut listeners = Listeners::default();
            listeners.node.port = node_address.port();
            listeners.node.listen = vec![ip];
            listeners.gateway = gateway.local_addr().unwrap();
            drop(node);
            let error = check(&listeners, &listeners, false).unwrap_err();
            assert!(error.message.contains("gateway-port-free"));
            drop(gateway);
            check(&listeners, &listeners, false).unwrap();
            let _node = TcpListener::bind(node_address).unwrap();
            let _gateway = TcpListener::bind(listeners.gateway).unwrap();
        }
    }

    #[test]
    fn deferred_checks_reject_overlaps_without_conflating_generations_or_families() {
        let mut source = Listeners::default();
        source.node.listen = vec![Ipv4Addr::LOCALHOST.into()];
        let mut target = source.clone();
        target.node.port = source.gateway.port();
        target.gateway.set_port(source.node.port);
        check(&source, &target, true).unwrap();
        target.gateway.set_port(target.node.port);
        assert!(
            check(&source, &target, true)
                .unwrap_err()
                .message
                .contains("target")
        );
        target.node.listen = vec![Ipv6Addr::UNSPECIFIED.into()];
        check(&source, &target, true).unwrap();
        target.node.listen.clear();
        assert!(check(&source, &target, true).is_err());
        target.node.listen = vec![Ipv4Addr::UNSPECIFIED.into(), Ipv4Addr::LOCALHOST.into()];
        target.gateway = source.gateway;
        target.node.port = source.node.port;
        assert!(
            check(&source, &target, true)
                .unwrap_err()
                .message
                .contains("daemon.listen")
        );
    }
}
