//! Read-only endpoint discovery for the local management client.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use nexcab_protocol::admin::{
    AdminErrorCode, AdminProtocolVersion, AdminResponse, AdminResponseBody, CatalogAccess,
    CatalogEntry, CatalogGroup, CatalogNode, CatalogQuery, NodeConnectionState, NodeSummaryView,
    ServiceCatalog,
};
use nexcab_protocol::message::{DirectoryEntry, EndpointType, ServiceStatus};

use super::{
    DirectorySyncCoordinator, HealthCoordinator, NodeManager, NodeResolution, ServiceRegistry,
    TcpMapping, TcpMappingHandle, reference_error, tcp_mapping_view, valid_service_target,
};

pub(super) struct Context<'a> {
    pub nodes: Option<&'a NodeManager>,
    pub directory_sync: Option<&'a DirectorySyncCoordinator>,
    pub health: Option<&'a HealthCoordinator>,
    pub tcp_mappings: Option<&'a TcpMappingHandle>,
}

type Mappings = BTreeMap<(String, String), TcpMapping>;
type Failure = (AdminErrorCode, &'static str);
pub(super) const TOO_LARGE: &str = "service catalog response exceeds management frame limit";
const UNAVAILABLE: Failure = (AdminErrorCode::Internal, "service catalog is unavailable");

enum Selection {
    Entry,
    Group,
    EntryThenGroup,
}

impl Context<'_> {
    pub(super) fn response(
        &self,
        protocol: AdminProtocolVersion,
        services: Option<&ServiceRegistry>,
        gateway: Option<SocketAddr>,
        query: CatalogQuery,
    ) -> AdminResponse {
        match self.catalog(services, gateway, query) {
            Ok(catalog) => AdminResponse {
                protocol,
                body: AdminResponseBody::ServiceCatalog { catalog },
            },
            Err((code, message)) => AdminResponse::error(protocol, code, message),
        }
    }

    // Load the authorized rows once, and only if a selected entry needs them.
    fn mapping(
        &self,
        mappings: &mut Option<Mappings>,
        node: &str,
        entry: &str,
    ) -> Result<Option<TcpMapping>, Failure> {
        if mappings.is_none() {
            let rows = self
                .tcp_mappings
                .ok_or(UNAVAILABLE)?
                .list_blocking()
                .map_err(|_| UNAVAILABLE)?;
            *mappings = Some(
                rows.into_iter()
                    .map(|row| ((row.source_node_id.clone(), row.entry_id.clone()), row))
                    .collect(),
            );
        }
        Ok(mappings
            .as_mut()
            .and_then(|rows| rows.remove(&(node.to_owned(), entry.to_owned()))))
    }

    fn catalog(
        &self,
        services: Option<&ServiceRegistry>,
        gateway: Option<SocketAddr>,
        query: CatalogQuery,
    ) -> Result<ServiceCatalog, Failure> {
        let snapshot = services.ok_or(UNAVAILABLE)?.current_snapshot();
        let mut catalog = ServiceCatalog {
            snapshot_version: snapshot.version(),
            gateway: gateway.ok_or(UNAVAILABLE)?.to_string(),
            local: Vec::new(),
            remote: Vec::new(),
        };
        let (peer, filter) = match query {
            scope @ (CatalogQuery::All | CatalogQuery::Local) => {
                catalog.local = snapshot.groups().iter().map(local_group).collect();
                if scope == CatalogQuery::Local {
                    return Ok(catalog);
                }
                (None, None)
            }
            CatalogQuery::Node { peer } => (Some(peer), None),
            CatalogQuery::Target {
                peer,
                target,
                group_only,
            } => {
                let selection = if group_only {
                    Selection::Group
                } else {
                    Selection::EntryThenGroup
                };
                (Some(peer), Some((target, selection)))
            }
            CatalogQuery::Entry { peer, entry_id } => {
                (Some(peer), Some((entry_id, Selection::Entry)))
            }
        };
        if let Some((target, _)) = &filter
            && !valid_service_target(target)
        {
            return Err((AdminErrorCode::InvalidService, "invalid service target"));
        }
        let Some(nodes) = self.nodes else {
            if peer.is_some() || self.directory_sync.is_some() {
                return Err(UNAVAILABLE);
            }
            return Ok(catalog);
        };
        let sync = self.directory_sync.ok_or(UNAVAILABLE)?;
        let mut summaries = nodes.node_list().map_err(|_| UNAVAILABLE)?;
        if let Some(id) = &peer {
            summaries.retain(|node| &node.node_id == id);
            if summaries.is_empty() {
                return Err((AdminErrorCode::NodeNotFound, "no active relation for peer"));
            }
        }
        let mut mappings = None;
        let mut lower_bound = 0;
        for node in summaries {
            let id = &node.node_id;
            let (grant, projection, confirmed) =
                sync.outbound_projection(id).map_err(|_| UNAVAILABLE)?;
            let version = projection.as_ref().map(|update| update.version);
            let mut entries = projection.map(|update| update.entries).unwrap_or_default();
            if let Some((target, selection)) = &filter {
                select_entries(&mut entries, target, selection);
                if entries.is_empty() {
                    return Err((AdminErrorCode::ServiceNotFound, "service not found"));
                }
            }
            if entries.is_empty() && peer.is_none() {
                continue;
            }
            let reference = gateway_reference(nodes, &node, &entries)?;
            let current = nodes
                .peer_manager()
                .and_then(|peers| peers.current_generation(id));
            let live = node.state == NodeConnectionState::Online
                && current.is_some()
                && current == confirmed;
            let health: BTreeMap<_, _> = self
                .health
                .filter(|_| live)
                .map(|health| health.views_now(id))
                .unwrap_or_default()
                .into_iter()
                .filter(|view| {
                    Some(view.directory_version) == version && Some(view.generation) == current
                })
                .map(|view| (view.entry_id, view.status))
                .collect();
            let cached = !live && !entries.is_empty();
            let mut groups = BTreeMap::new();
            entries.sort_by(|a, b| a.service.entry_id.cmp(&b.service.entry_id));
            for entry in entries {
                let service = entry.service;
                // Bound accumulated results even across many separate 1 MiB directories.
                // The final frame limit is checked against the actual encoded envelope.
                lower_bound += service.entry_id.len()
                    + service.name.len()
                    + service.endpoint.as_ref().map_or(0, String::len)
                    + "entry_id".len()
                    + "name".len()
                    + "status".len()
                    + "access".len();
                if lower_bound > nexcab_protocol::frame::MAX_ADMIN_FRAME_BYTES {
                    return Err((AdminErrorCode::ResponseTooLarge, TOO_LARGE));
                }
                let access = match service.endpoint_type {
                    EndpointType::HttpPath => CatalogAccess::HttpPath {
                        endpoint: service.endpoint.ok_or(UNAVAILABLE)?,
                    },
                    EndpointType::TcpPort => {
                        let row = self
                            .mapping(&mut mappings, id, &service.entry_id)?
                            .filter(|row| grant.as_ref() == Some(&row.grant_id));
                        let ready =
                            live && row.as_ref().is_some_and(|row| mapping_ready(nodes, row));
                        CatalogAccess::TcpPort {
                            mapping: row.map(tcp_mapping_view),
                            ready,
                        }
                    }
                };
                let group =
                    groups
                        .entry(service.group_id.clone())
                        .or_insert_with(|| CatalogGroup {
                            group_id: service.group_id,
                            name: service.group_name,
                            enabled: true,
                            entries: Vec::new(),
                        });
                group.entries.push(CatalogEntry {
                    status: if live {
                        health
                            .get(&service.entry_id)
                            .copied()
                            .unwrap_or(entry.status)
                    } else {
                        ServiceStatus::Unknown
                    },
                    entry_id: service.entry_id,
                    name: service.name,
                    access,
                });
            }
            catalog.remote.push(CatalogNode {
                node,
                reference,
                cached,
                groups: groups.into_values().collect(),
            });
        }
        catalog
            .remote
            .sort_by(|a, b| node_order(&a.node).cmp(&node_order(&b.node)));
        Ok(catalog)
    }
}

fn local_group(group: &nexcab_core::ServiceGroup) -> CatalogGroup {
    CatalogGroup {
        group_id: group.group_id.clone(),
        name: group.name.clone(),
        enabled: group.enabled,
        entries: group
            .entries
            .iter()
            .map(|entry| CatalogEntry {
                entry_id: entry.entry_id.clone(),
                name: entry.name.clone(),
                status: ServiceStatus::Unknown,
                access: match &entry.endpoint {
                    Some(endpoint) => CatalogAccess::HttpPath {
                        endpoint: endpoint.clone(),
                    },
                    None => CatalogAccess::Direct {
                        address: entry.upstream.display().to_owned(),
                    },
                },
            })
            .collect(),
    }
}

fn select_entries(entries: &mut Vec<DirectoryEntry>, target: &str, selection: &Selection) {
    let by_entry = match selection {
        Selection::Entry => true,
        Selection::Group => false,
        Selection::EntryThenGroup => entries.iter().any(|entry| entry.service.entry_id == target),
    };
    entries.retain(|entry| {
        if by_entry {
            entry.service.entry_id == target
        } else {
            entry.service.group_id == target
        }
    });
}

fn mapping_ready(nodes: &NodeManager, row: &TcpMapping) -> bool {
    let (Some(tcp), Some(port)) = (nodes.tcp_coordinator(), row.assigned_port) else {
        return false;
    };
    tcp.redirect_gate(
        &row.source_node_id,
        &row.entry_id,
        row.state == crate::tcp::mapping::MappingState::Active,
        &row.grant_id,
        port,
    )
    .is_ok()
}

fn node_order(node: &NodeSummaryView) -> (bool, &str, &str, &str) {
    (
        node.state != NodeConnectionState::Online,
        node.alias.as_deref().unwrap_or(&node.name),
        &node.name,
        &node.node_id,
    )
}

// An inactive peer's alias can shadow a name or an ID prefix. Use the same
// resolver as the gateway, including for nodes outside the selected results.
fn gateway_reference(
    nodes: &NodeManager,
    node: &NodeSummaryView,
    entries: &[DirectoryEntry],
) -> Result<Option<String>, Failure> {
    let longest = entries
        .iter()
        .filter_map(|entry| entry.service.endpoint.as_ref().map(String::len))
        .max()
        .unwrap_or_default();
    let budget = nexcab_core::MAX_ENDPOINT_BYTES.saturating_sub(longest);
    let candidates = node
        .alias
        .as_deref()
        .into_iter()
        .chain([node.name.as_str()])
        .chain((8..64).chain(4..8).map(|len| &node.node_id[..len]));
    let mut shortest = None;
    for candidate in candidates {
        let bytes = nexcab_core::remote_http_prefix(candidate).len();
        if shortest.is_some_and(|(len, _)| len <= bytes) {
            continue;
        }
        if !nexcab_core::is_node_id(candidate)
            && matches!(nodes.resolve_node_reference(candidate).map_err(reference_error)?,
                NodeResolution::Found(id) if id == node.node_id)
        {
            if bytes <= budget {
                return Ok(Some(candidate.to_owned()));
            }
            // Some endpoints may be too long even with the shortest selector.
            shortest = Some((bytes, candidate));
        }
    }
    Ok(shortest.map(|(_, reference)| reference.to_owned()))
}
