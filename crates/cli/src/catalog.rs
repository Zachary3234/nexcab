//! Human-readable service endpoints. Local group details use the full service_show view.

use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::process::ExitCode;

use nexcab_client::{AdminClient, AdminError};
use nexcab_protocol::admin::{
    AdminErrorCode, CatalogAccess, CatalogGroup, CatalogNode, CatalogQuery, MappingMode,
    MappingState, NodeConnectionState,
};
use nexcab_protocol::message::ServiceStatus;

use super::style::{self, OUT, label};
use super::{EXIT_INCOMPATIBLE_VERSION, EXIT_OK, report_error, report_peer_error};

pub(super) fn run(client: &mut AdminClient, query: CatalogQuery) -> ExitCode {
    let local_only = query == CatalogQuery::Local;
    let show_local = matches!(query, CatalogQuery::All | CatalogQuery::Local);
    let catalog = match client.service_catalog(query) {
        Ok(catalog) => catalog,
        Err(AdminError::IncompatibleVersion { client, daemon })
            if daemon.major == client.major && daemon.minor < 1 =>
        {
            style::error(format_args!(
                "service catalog requires management protocol 1.1 (daemon {daemon}). Upgrade nexcabd."
            ));
            return ExitCode::from(EXIT_INCOMPATIBLE_VERSION);
        }
        Err(error) => {
            return report_peer_error(error, |code| match code {
                AdminErrorCode::ServiceNotFound => "service not found",
                AdminErrorCode::ResponseTooLarge => {
                    "service catalog exceeds management frame limit. Query one node, group or entry"
                }
                AdminErrorCode::UnsupportedRequest => {
                    "service catalog is not supported by the daemon. Upgrade nexcabd"
                }
                _ => "service catalog is unavailable",
            });
        }
    };
    let Ok(mut gateway) = catalog.gateway.parse::<SocketAddr>() else {
        return report_error(AdminError::UnexpectedResponse);
    };
    if gateway.ip().is_unspecified() {
        gateway.set_ip(if gateway.is_ipv4() {
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        } else {
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        });
    }
    if (local_only && !catalog.remote.is_empty())
        || (!show_local && (!catalog.local.is_empty() || catalog.remote.len() != 1))
    {
        return report_error(AdminError::UnexpectedResponse);
    }
    if show_local {
        println!(
            "snapshot_version: {}\n\n{}",
            catalog.snapshot_version,
            OUT.title("local:")
        );
        print_groups(gateway, &catalog.local, None);
    }
    for peer in &catalog.remote {
        if show_local {
            println!();
        }
        print_node(peer);
        print_groups(gateway, &peer.groups, Some(peer));
    }
    ExitCode::from(EXIT_OK)
}

fn print_node(peer: &CatalogNode) {
    let node = &peer.node;
    let name = if nexcab_core::is_node_id(&node.name) {
        &node.name[..8]
    } else {
        &node.name
    };
    print!(
        "{} alias={}",
        OUT.title(format_args!("remote: {}", label(name))),
        node.alias.as_deref().map(label).as_deref().unwrap_or("-")
    );
    if let Some(reference) = &peer.reference
        && reference != &node.name
        && Some(reference) != node.alias.as_ref()
    {
        print!(" ({})", label(reference));
    }
    print!(" state={}", OUT.status(node.state.as_str()));
    if let Some(reason) = node.offline_reason {
        print!(" offline_reason={}", reason.as_str());
    }
    if peer.cached {
        print!(" {}", OUT.warning("(cached)"));
    }
    println!();
    if peer.groups.is_empty() {
        println!("  (no shared services)");
    }
}

fn print_groups(gateway: SocketAddr, groups: &[CatalogGroup], peer: Option<&CatalogNode>) {
    for group in groups {
        print!(
            "  {}",
            OUT.underline(format_args!(
                "group: {} ({})",
                label(&group.group_id),
                label(&group.name)
            ))
        );
        if peer.is_none() {
            print!(" enabled={}", group.enabled);
        }
        println!();
        for entry in &group.entries {
            let mut available = group.enabled
                && peer.is_none_or(|remote| {
                    !remote.cached && remote.node.state == NodeConnectionState::Online
                });
            let (address, details) = match &entry.access {
                CatalogAccess::HttpPath { endpoint } => {
                    let address = http_address(gateway, peer, endpoint);
                    (address, "http_path".to_owned())
                }
                CatalogAccess::Direct { address } => {
                    (Some(label(address)), "tcp_port mode=direct".to_owned())
                }
                CatalogAccess::TcpPort { mapping, ready } => {
                    let row = mapping.as_ref();
                    let state = row.map_or(MappingState::Unallocated, |row| row.state);
                    let mode = row.map_or(MappingMode::Auto, |row| row.mode);
                    available &= *ready && state == MappingState::Active;
                    let mut details =
                        format!("tcp_port mode={mode} state={}", OUT.status(state.as_str()));
                    if let Some(error) = row
                        .and_then(|row| row.last_error.as_deref())
                        .filter(|error| !error.is_empty())
                    {
                        write!(details, " last_error={}", label(error)).unwrap();
                    }
                    (
                        row.and_then(|row| row.assigned_port)
                            .map(|port| format!("127.0.0.1:{port}")),
                        details,
                    )
                }
            };
            available &= address.is_some();
            let mut address = address.map_or_else(|| "-".to_owned(), |s| OUT.underline(s));
            if !available {
                write!(address, " {}", OUT.warning("(unavailable)")).unwrap();
            }
            let health = match entry.status {
                ServiceStatus::Healthy => format!(" status={}", OUT.status("healthy")),
                ServiceStatus::Unhealthy => format!(" status={}", OUT.status("unhealthy")),
                ServiceStatus::Unknown => String::new(),
            };
            println!(
                "    entry: {address} id={} ({}) endpoint_type={details}{health}",
                label(&entry.entry_id),
                label(&entry.name)
            );
        }
    }
}

fn http_address(gateway: SocketAddr, peer: Option<&CatalogNode>, endpoint: &str) -> Option<String> {
    let mut path = match peer {
        Some(peer) => nexcab_core::remote_http_prefix(peer.reference.as_deref()?),
        None => "/api".to_owned(),
    };
    path.push_str(endpoint);
    if !endpoint.starts_with('/')
        || endpoint.starts_with("/node:")
        || endpoint == "/directory"
        || endpoint.starts_with("/directory/")
        || !endpoint
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~!$&'()*+,;=:@/%".contains(&b))
        || nexcab_core::validate_http_path(&path).is_err()
    {
        return None;
    }
    Some(format!("http://{gateway}{path}"))
}

#[cfg(test)]
mod tests {
    use super::http_address;

    #[test]
    fn gateway_paths_are_raw_and_unroutable_targets_are_not_links() {
        let gateway = "127.0.0.1:6100".parse().unwrap();
        assert_eq!(
            http_address(gateway, None, "/a//b%2fc/%25/").as_deref(),
            Some("http://127.0.0.1:6100/api/a//b%2fc/%25/")
        );
        for path in [
            "/directory",
            "/directory/x",
            "/node:other/api",
            "/a?secret",
            "/%xx",
            "/字",
            "/x\n",
        ] {
            assert!(http_address(gateway, None, path).is_none());
        }
        assert!(http_address(gateway, None, &format!("/{}", "a".repeat(4095))).is_none());
    }
}
