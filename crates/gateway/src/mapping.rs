//! Raw HTTP request-target classification, route matching, URI mapping, and
//! local directory JSON rendering.
//!
//! All matching happens on the raw request path (no percent decoding or
//! dot-segment normalization). The gateway public prefix `/api` is removed
//! before matching service paths.

use std::fmt;

use nexcab_core::{
    EndpointType, RouteMatch, RouteSnapshot, Upstream, WebSocketPolicy, validate_http_path,
};
use serde::Serialize;

/// Public gateway route prefix.
pub const GATEWAY_PREFIX: &str = "/api";
/// Reserved public path for the local aggregated directory.
pub const RESERVED_DIRECTORY_PUBLIC: &str = "/api/directory";
/// Reserved public prefix for cross-node routing.
pub const RESERVED_NODE_PUBLIC_PREFIX: &str = "/api/node:";
/// Reserved raw path prefix for the TCP service redirect family.
pub const RESERVED_TCP_PUBLIC_PREFIX: &str = "/tcp/";
/// Reserved raw path prefix for remote TCP entry redirects.
pub const RESERVED_TCP_NODE_PREFIX: &str = "/tcp/node:";

/// A raw request target split into path and optional query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParsedTarget<'a> {
    /// Raw path before the first `?`.
    pub path: &'a str,
    /// Raw query after the first `?`, without the `?`.
    pub query: Option<&'a str>,
}

/// Reasons a request target is rejected before any routing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetError {
    /// The request target is not an absolute origin-form path.
    NotOriginForm,
    /// The request target contains a fragment (`#`).
    FragmentNotAllowed,
    /// The request target contains whitespace or control characters.
    InvalidCharacter,
    /// The path violates the shared path syntax.
    InvalidPath,
}

impl fmt::Display for TargetError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::NotOriginForm => "request target must be an origin-form absolute path",
            Self::FragmentNotAllowed => "request target must not contain a fragment",
            Self::InvalidCharacter => "request target contains an invalid character",
            Self::InvalidPath => "request path violates the path syntax",
        };
        formatter.write_str(text)
    }
}

impl std::error::Error for TargetError {}

/// Parses and validates one raw request target (origin-form only).
///
/// The path is validated with the shared path rules. Query bytes are split at
/// the first `?` and preserved verbatim without percent validation.
pub fn parse_request_target(target: &str) -> Result<ParsedTarget<'_>, TargetError> {
    if !target.starts_with('/') {
        return Err(TargetError::NotOriginForm);
    }
    if target.contains('#') {
        return Err(TargetError::FragmentNotAllowed);
    }
    if target
        .chars()
        .any(|character| character.is_whitespace() || character.is_control())
    {
        return Err(TargetError::InvalidCharacter);
    }
    let (path, query) = match target.find('?') {
        Some(index) => (&target[..index], Some(&target[index + 1..])),
        None => (target, None),
    };
    validate_http_path(path).map_err(|_| TargetError::InvalidPath)?;
    Ok(ParsedTarget { path, query })
}

/// Classification of a public request path before service matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PublicPath<'a> {
    /// Public path outside the `/api` gateway prefix.
    OutsideGateway,
    /// `/api/directory` or `/api/directory/` local directory query.
    LocalDirectory,
    /// `/api/directory/{node_ref}...` reserved for remote directory queries.
    DirectoryNotFound,
    /// `/api/node:{node_ref}/{path...}` cross-node route.
    NodeRoute {
        /// Raw node reference: 64-hex node id or display name.
        node_ref: &'a str,
        /// Service path after the node prefix (always starts with `/`).
        service_path: &'a str,
    },
    /// Service path after stripping `/api` (always starts with `/`).
    Service(&'a str),
}

/// Classifies a raw public path.
///
/// The raw path must already be validated. Reserved control paths take
/// precedence over all registered service endpoints.
pub fn classify_public_path(path: &str) -> PublicPath<'_> {
    if path == RESERVED_DIRECTORY_PUBLIC || path == "/api/directory/" {
        return PublicPath::LocalDirectory;
    }
    if path.starts_with("/api/directory/") {
        return PublicPath::DirectoryNotFound;
    }
    if let Some(rest) = path.strip_prefix(RESERVED_NODE_PUBLIC_PREFIX) {
        let (node_ref, service_path) = match rest.find('/') {
            Some(index) => (&rest[..index], &rest[index..]),
            None => (rest, "/"),
        };
        return PublicPath::NodeRoute {
            node_ref,
            service_path,
        };
    }
    if path == GATEWAY_PREFIX {
        return PublicPath::Service("/");
    }
    if let Some(service_path) = path.strip_prefix("/api/") {
        // Re-attach the leading slash so the service path still starts with '/'.
        let index = path.len() - service_path.len() - 1;
        return PublicPath::Service(&path[index..]);
    }
    PublicPath::OutsideGateway
}

/// Returns whether a raw node reference is a node id or display-name shape.
fn is_valid_node_ref(node_ref: &str) -> bool {
    !node_ref.is_empty()
        && node_ref.len() <= 256
        && node_ref
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

/// Classification of a raw path inside the reserved `/tcp/` family.
///
/// The family is evaluated on the raw request path before `/api` service
/// routing and is independent of the gateway prefix: no percent decoding and
/// no dot-segment normalization happens here, and the query string (already
/// split off by [`parse_request_target`]) is ignored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpPath<'a> {
    /// `/tcp/{service_id}` local entry redirect.
    Local {
        /// Raw remainder after `/tcp/`, possibly containing `/`.
        service_id: &'a str,
    },
    /// `/tcp/node:{node_ref}/{service_id}` remote entry redirect.
    Remote {
        /// Raw node reference between `node:` and the first following `/`.
        node_ref: &'a str,
        /// Raw remainder after that `/`, never empty.
        service_id: &'a str,
    },
    /// The node reference violates the shared shape; reject with 400.
    InvalidNodeRef,
    /// The service id is empty or the separator is missing; reject with 404.
    NotFound,
}

/// Classifies a raw path inside the reserved `/tcp/` family.
///
/// Returns `None` when the path does not belong to the family (bare `/tcp`
/// and paths such as `/tcpfoo` stay ordinary unmatched paths). The node form
/// is recognized by the `/tcp/node:` prefix and takes precedence over the
/// local form; the split happens at the first `/` after `node:`.
pub fn classify_tcp_path(path: &str) -> Option<TcpPath<'_>> {
    // The node form is recognized first and takes precedence over the local
    // form; the split happens at the first `/` after `node:`.
    if let Some(node_rest) = path.strip_prefix(RESERVED_TCP_NODE_PREFIX) {
        let (node_ref, service_id) = match node_rest.find('/') {
            Some(index) => (&node_rest[..index], &node_rest[index + 1..]),
            None => (node_rest, ""),
        };
        if !is_valid_node_ref(node_ref) {
            return Some(TcpPath::InvalidNodeRef);
        }
        if service_id.is_empty() {
            return Some(TcpPath::NotFound);
        }
        return Some(TcpPath::Remote {
            node_ref,
            service_id,
        });
    }
    let rest = path.strip_prefix(RESERVED_TCP_PUBLIC_PREFIX)?;
    if rest.is_empty() {
        return Some(TcpPath::NotFound);
    }
    Some(TcpPath::Local { service_id: rest })
}

/// Resolves a local `/tcp/{service_id}` redirect against the snapshot.
///
/// Only enabled groups contribute; the entry id must match the raw service id
/// exactly and the entry must be a `tcp_port` entry. Success yields the
/// upstream root address as an absolute `http://<authority>/` location
/// (IPv6 hosts bracketed, declared host text preserved). Disabled groups,
/// non-`tcp_port` entries and unknown ids all yield `NotFound`. This lookup
/// is read-only: it never touches listeners, mappings or allocation state.
fn resolve_local_tcp_redirect(snapshot: &RouteSnapshot, service_id: &str) -> GatewayResolution {
    for group in snapshot.groups() {
        if !group.enabled {
            continue;
        }
        for entry in &group.entries {
            if entry.entry_id != service_id {
                continue;
            }
            if entry.endpoint_type != EndpointType::TcpPort {
                return GatewayResolution::NotFound;
            }
            let authority = upstream_authority(entry.upstream.host(), entry.upstream.port());
            return GatewayResolution::TcpRedirect {
                location: format!("http://{authority}/"),
            };
        }
    }
    GatewayResolution::NotFound
}

/// Returns the URI authority string (`host:port`, bracketed for IPv6).
pub fn upstream_authority(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// One resolved local service route ready for forwarding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRoute {
    /// Owning service group id.
    pub group_id: String,
    /// Matched entry id.
    pub entry_id: String,
    /// Shown entry name.
    pub entry_name: String,
    /// Upstream host without IPv6 brackets.
    pub host: String,
    /// Upstream port.
    pub port: u16,
    /// Upstream `host:port` authority used for the Host header.
    pub authority: String,
    /// Mapped upstream origin-form target (path plus optional raw query).
    pub target: String,
    /// Whether the upstream was declared with an `https://` URI.
    pub tls: bool,
    /// Entry WebSocket upgrade policy; `None` disables WebSocket upgrades.
    pub ws: Option<WebSocketPolicy>,
}

/// Outcome of resolving one gateway request against a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayResolution {
    /// Reserved local directory JSON body.
    LocalDirectory {
        /// Rendered JSON body.
        json: String,
    },
    /// Reserved remote directory path (not implemented).
    DirectoryNotFound,
    /// Cross-node route with parsed node reference and service path.
    NodeRoute {
        /// Raw node reference (node id or display name).
        node_ref: String,
        /// Requested service path including the raw query.
        service_path: String,
        /// Raw query after the first `?`, without the `?`.
        query: Option<String>,
    },
    /// A local service match ready to forward.
    Service(ServiceRoute),
    /// Reserved `/tcp/{service_id}` local redirect to the upstream root.
    TcpRedirect {
        /// Absolute `http://<authority>/` redirect location.
        location: String,
    },
    /// Reserved `/tcp/node:{node_ref}/{service_id}` remote redirect awaiting
    /// the injected [`crate::tcp::TcpEntryResolver`].
    TcpRemote {
        /// Raw node reference (node id or display name).
        node_ref: String,
        /// Raw service id (remote entry id) without a leading slash.
        service_id: String,
    },
    /// Path outside `/api` or no registered route matched.
    NotFound,
    /// Method not allowed on the reserved local directory route.
    MethodNotAllowed,
    /// Malformed request target; return 400 without touching upstream.
    BadRequest(TargetError),
}

/// Maps a matched route to its upstream origin-form target.
///
/// Exact targets with an upstream URI path use that path as a complete
/// replacement; exact targets without an upstream path pass the service path
/// unchanged. Prefix targets prepend the upstream path (when present) to the
/// raw suffix by literal concatenation without inserting slashes.
pub fn map_service_route(matched: &RouteMatch<'_>, parsed: ParsedTarget<'_>) -> ServiceRoute {
    let service_path = parsed.path;
    let upstream = &matched.entry.upstream;
    let upstream_path = match (matched.is_prefix, upstream.path()) {
        (false, Some(path)) => path.to_owned(),
        (true, Some(path)) => {
            let suffix = service_path
                .strip_prefix(matched.endpoint)
                .unwrap_or(service_path);
            let mut mapped = String::with_capacity(path.len() + suffix.len());
            mapped.push_str(path);
            mapped.push_str(suffix);
            mapped
        }
        (_, None) => service_path.to_owned(),
    };
    let mut target = upstream_path;
    if let Some(query) = parsed.query {
        target.push('?');
        target.push_str(query);
    }
    ServiceRoute {
        group_id: matched.group.group_id.clone(),
        entry_id: matched.entry.entry_id.clone(),
        entry_name: matched.entry.name.clone(),
        host: upstream.host().to_owned(),
        port: upstream.port(),
        authority: upstream_authority(upstream.host(), upstream.port()),
        target,
        tls: upstream.is_https(),
        ws: matched.entry.ws.clone(),
    }
}

/// Resolves one request against the snapshot following the contracts.
pub fn route_request(snapshot: &RouteSnapshot, method: &str, target: &str) -> GatewayResolution {
    let parsed = match parse_request_target(target) {
        Ok(parsed) => parsed,
        Err(error) => return GatewayResolution::BadRequest(error),
    };
    // The reserved `/tcp/` family is evaluated before `/api` service routing
    // and independent of the gateway prefix. Non-GET methods on the family
    // reuse the reserved control-path 405 response; bare `/tcp` (no trailing
    // slash) is not part of the family and stays a plain 404.
    if let Some(tcp_path) = classify_tcp_path(parsed.path) {
        if method != "GET" {
            return GatewayResolution::MethodNotAllowed;
        }
        return match tcp_path {
            TcpPath::Local { service_id } => resolve_local_tcp_redirect(snapshot, service_id),
            TcpPath::Remote {
                node_ref,
                service_id,
            } => GatewayResolution::TcpRemote {
                node_ref: node_ref.to_owned(),
                service_id: service_id.to_owned(),
            },
            TcpPath::InvalidNodeRef => GatewayResolution::BadRequest(TargetError::InvalidPath),
            TcpPath::NotFound => GatewayResolution::NotFound,
        };
    }
    match classify_public_path(parsed.path) {
        PublicPath::OutsideGateway => GatewayResolution::NotFound,
        PublicPath::LocalDirectory => {
            if method == "GET" {
                GatewayResolution::LocalDirectory {
                    json: render_directory_json(snapshot),
                }
            } else {
                GatewayResolution::MethodNotAllowed
            }
        }
        PublicPath::DirectoryNotFound => {
            if method == "GET" {
                GatewayResolution::DirectoryNotFound
            } else {
                GatewayResolution::MethodNotAllowed
            }
        }
        PublicPath::NodeRoute {
            node_ref,
            service_path,
        } => {
            if !is_valid_node_ref(node_ref) {
                return GatewayResolution::BadRequest(TargetError::InvalidPath);
            }
            GatewayResolution::NodeRoute {
                node_ref: node_ref.to_owned(),
                service_path: service_path.to_owned(),
                query: parsed.query.map(str::to_owned),
            }
        }
        PublicPath::Service(service_path) => {
            let service_path = if parsed.path == GATEWAY_PREFIX {
                "/"
            } else {
                service_path
            };
            let service_parsed = ParsedTarget {
                path: service_path,
                query: parsed.query,
            };
            match snapshot.match_http(service_path) {
                Some(matched) => {
                    GatewayResolution::Service(map_service_route(&matched, service_parsed))
                }
                None => GatewayResolution::NotFound,
            }
        }
    }
}

/// Serialized local directory payload.
///
/// Field order matches the published directory contract; entries are appended
/// in snapshot order (groups and entries sorted by id) and only enabled groups
/// contribute. Upstream addresses are deliberately not represented.
#[derive(Debug, Serialize)]
struct DirectoryOutput<'a> {
    snapshot_version: u64,
    services: Vec<DirectoryServiceEntry<'a>>,
}

/// One service entry in the local directory payload.
///
/// `endpoint` is present only for HTTP path entries that declare one; TCP port
/// entries omit the field entirely rather than serializing `null`.
#[derive(Debug, Serialize)]
struct DirectoryServiceEntry<'a> {
    entry_id: &'a str,
    name: &'a str,
    endpoint_type: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    endpoint: Option<&'a str>,
    group_id: &'a str,
    group_name: &'a str,
}

/// Renders the local directory JSON for enabled service groups.
///
/// The output is deterministic (groups sorted by id, entries sorted by id),
/// includes HTTP and TCP service summaries, and never includes upstream
/// addresses. Serialization uses `serde_json` with the dedicated output
/// structs above, so escaping of quotes, backslashes and control characters
/// follows the JSON serializer instead of a hand-written writer.
pub fn render_directory_json(snapshot: &RouteSnapshot) -> String {
    let mut services = Vec::new();
    for group in snapshot.groups() {
        if !group.enabled {
            continue;
        }
        for entry in &group.entries {
            let endpoint = if entry.endpoint_type == EndpointType::HttpPath {
                entry.endpoint.as_deref()
            } else {
                None
            };
            services.push(DirectoryServiceEntry {
                entry_id: &entry.entry_id,
                name: &entry.name,
                endpoint_type: entry.endpoint_type.as_str(),
                endpoint,
                group_id: &group.group_id,
                group_name: &group.name,
            });
        }
    }
    let output = DirectoryOutput {
        snapshot_version: snapshot.version(),
        services,
    };
    serde_json::to_string(&output)
        .expect("directory output contains only strings and integers and cannot fail to serialize")
}

/// Parses an upstream declaration (used by tests and adapters).
pub fn parse_upstream(raw: &str, entry_id: &str) -> Result<Upstream, String> {
    Upstream::parse(raw, EndpointType::HttpPath, entry_id).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::{
        GatewayResolution, PublicPath, TargetError, TcpPath, classify_public_path,
        classify_tcp_path, parse_request_target, render_directory_json, route_request,
    };
    use nexcab_core::{
        EndpointType, RouteSnapshot, ServiceEntry, ServiceGroup, Upstream, Visibility,
    };

    fn http_entry(entry_id: &str, endpoint: &str, upstream: &str) -> ServiceEntry {
        ServiceEntry {
            ws: None,
            entry_id: entry_id.to_owned(),
            name: format!("Entry {entry_id}"),
            endpoint_type: EndpointType::HttpPath,
            endpoint: Some(endpoint.to_owned()),
            upstream: Upstream::parse(upstream, EndpointType::HttpPath, entry_id)
                .expect("valid upstream"),
            visibility: None,
            auth: false,
            health_check: None,
        }
    }

    fn snapshot_with(entries: &[(&str, &str, &str)]) -> RouteSnapshot {
        let groups = entries
            .iter()
            .enumerate()
            .map(|(index, (entry_id, endpoint, upstream))| ServiceGroup {
                group_id: format!("group-{index}"),
                name: format!("Group {index}"),
                visibility: Visibility::Local,
                enabled: true,
                health_check: None,
                entries: vec![http_entry(entry_id, endpoint, upstream)],
            })
            .collect();
        RouteSnapshot::build(7, groups).expect("valid snapshot")
    }

    fn service_target(snapshot: &RouteSnapshot, method: &str, target: &str) -> String {
        match route_request(snapshot, method, target) {
            GatewayResolution::Service(route) => route.target,
            other => panic!("expected service route for {target}, got {other:?}"),
        }
    }

    #[test]
    fn request_target_validation_rejects_fragments_controls_and_bad_encoding() {
        let parsed = parse_request_target("/api/ollama/v1/models?k=2&k=1").expect("valid target");
        assert_eq!(parsed.path, "/api/ollama/v1/models");
        assert_eq!(parsed.query, Some("k=2&k=1"));
        for (target, expected) in [
            ("api/v1", TargetError::NotOriginForm),
            ("/api/v1#frag", TargetError::FragmentNotAllowed),
            ("/api/v1 x", TargetError::InvalidCharacter),
            ("/api/bad%2", TargetError::InvalidPath),
            ("/api/../secret", TargetError::InvalidPath),
            ("/api/a\\b", TargetError::InvalidPath),
        ] {
            assert_eq!(
                parse_request_target(target).expect_err("target rejected"),
                expected,
                "unexpected error for {target:?}"
            );
        }
        // Malformed percent escapes in the query are forwarded verbatim.
        let parsed = parse_request_target("/api/v1/models?q=%zz").expect("raw query accepted");
        assert_eq!(parsed.query, Some("q=%zz"));
    }

    #[test]
    fn public_path_classification_matches_prefix_and_reserved_scopes() {
        assert_eq!(
            classify_public_path("/api/ollama/"),
            PublicPath::Service("/ollama/")
        );
        assert_eq!(classify_public_path("/api/"), PublicPath::Service("/"));
        assert_eq!(classify_public_path("/api"), PublicPath::Service("/"));
        assert_eq!(
            classify_public_path("/api/directory"),
            PublicPath::LocalDirectory
        );
        assert_eq!(
            classify_public_path("/api/directory/"),
            PublicPath::LocalDirectory
        );
        assert_eq!(
            classify_public_path("/api/directory/node-a/x"),
            PublicPath::DirectoryNotFound
        );
        assert_eq!(
            classify_public_path("/api/directoryfoo/x"),
            PublicPath::Service("/directoryfoo/x")
        );
        assert_eq!(
            classify_public_path("/api/node:gpu/v1"),
            PublicPath::NodeRoute {
                node_ref: "gpu",
                service_path: "/v1"
            }
        );
        assert_eq!(
            classify_public_path("/api/node:gpu"),
            PublicPath::NodeRoute {
                node_ref: "gpu",
                service_path: "/"
            }
        );
        assert_eq!(classify_public_path("/other"), PublicPath::OutsideGateway);
        assert_eq!(classify_public_path("/apifoo"), PublicPath::OutsideGateway);
    }

    #[test]
    fn section_3_5_four_mapping_cases_match_exactly() {
        let exact = snapshot_with(&[("m", "/ollama/v1/models", "http://127.0.0.1:8080/v1/")]);
        assert_eq!(
            service_target(&exact, "GET", "/api/ollama/v1/models?k=1&k=2"),
            "/v1/?k=1&k=2"
        );
        assert_eq!(
            route_request(&exact, "GET", "/api/ollama/v1/models/extra"),
            GatewayResolution::NotFound
        );

        let passthrough = snapshot_with(&[("m", "/ollama/", "127.0.0.1:8080")]);
        assert_eq!(
            service_target(&passthrough, "GET", "/api/ollama/v1/models?k=1&k=2"),
            "/ollama/v1/models?k=1&k=2"
        );

        let root = snapshot_with(&[("m", "/ollama/", "http://127.0.0.1:8080/")]);
        assert_eq!(
            service_target(&root, "GET", "/api/ollama/v1/models?k=1&k=2"),
            "/v1/models?k=1&k=2"
        );

        let nested = snapshot_with(&[("m", "/ollama/v1/", "http://127.0.0.1:8080/v1/")]);
        assert_eq!(
            service_target(&nested, "GET", "/api/ollama/v1/models?k=1&k=2"),
            "/v1/models?k=1&k=2"
        );
    }

    #[test]
    fn exact_target_without_path_passes_service_path_and_explicit_root_replaces() {
        let no_path = snapshot_with(&[("m", "/ollama/v1/models", "127.0.0.1:8080")]);
        assert_eq!(
            service_target(&no_path, "POST", "/api/ollama/v1/models?k=1&k=2"),
            "/ollama/v1/models?k=1&k=2"
        );
        let root = snapshot_with(&[("m", "/ollama/v1/models", "http://127.0.0.1:8080/")]);
        assert_eq!(service_target(&root, "GET", "/api/ollama/v1/models"), "/");
    }

    #[test]
    fn prefix_target_without_trailing_slash_concatenates_literally() {
        let no_slash = snapshot_with(&[("m", "/ollama/", "http://127.0.0.1:8080/v1")]);
        assert_eq!(
            service_target(&no_slash, "GET", "/api/ollama/v1/models"),
            "/v1v1/models"
        );
        assert_eq!(service_target(&no_slash, "GET", "/api/ollama/"), "/v1");
        let no_slash_exact = snapshot_with(&[("m", "/ollama/v1/", "http://127.0.0.1:8080/v1")]);
        assert_eq!(
            service_target(&no_slash_exact, "GET", "/api/ollama/v1/models"),
            "/v1models"
        );
    }

    #[test]
    fn encoded_paths_are_matched_and_forwarded_raw() {
        let encoded = snapshot_with(&[("m", "/ollama/", "http://127.0.0.1:8080/v1/")]);
        assert_eq!(
            service_target(&encoded, "GET", "/api/ollama/a%2Fb?x=%2f&y=a+b"),
            "/v1/a%2Fb?x=%2f&y=a+b"
        );
        assert_eq!(
            service_target(&encoded, "GET", "/api/ollama/a%2fb"),
            "/v1/a%2fb"
        );
        let literal = snapshot_with(&[("m", "/ollama/a%2Fb", "127.0.0.1:8080")]);
        assert_eq!(
            service_target(&literal, "GET", "/api/ollama/a%2Fb?q=1"),
            "/ollama/a%2Fb?q=1"
        );
        assert_eq!(
            route_request(&literal, "GET", "/api/ollama/a/b"),
            GatewayResolution::NotFound
        );
        assert_eq!(
            route_request(&literal, "GET", "/api/ollama/a%2"),
            GatewayResolution::BadRequest(TargetError::InvalidPath)
        );
    }

    #[test]
    fn directory_scope_precedes_services_and_rejects_non_get() {
        let root = snapshot_with(&[("root", "/", "http://127.0.0.1:8080/")]);
        match route_request(&root, "GET", "/api/directory") {
            GatewayResolution::LocalDirectory { json } => {
                assert!(json.contains("\"snapshot_version\":7"));
                assert!(!json.contains("upstream"));
                assert!(!json.contains("127.0.0.1"));
            }
            other => panic!("unexpected directory resolution: {other:?}"),
        }
        assert_eq!(
            route_request(&root, "GET", "/api/directory/node-a"),
            GatewayResolution::DirectoryNotFound
        );
        assert_eq!(
            route_request(&root, "POST", "/api/directory"),
            GatewayResolution::MethodNotAllowed
        );
        assert_eq!(
            route_request(&root, "POST", "/api/directory/node-a"),
            GatewayResolution::MethodNotAllowed
        );
        assert_eq!(
            route_request(&root, "POST", "/api/node:gpu/v1?x=1"),
            GatewayResolution::NodeRoute {
                node_ref: "gpu".to_owned(),
                service_path: "/v1".to_owned(),
                query: Some("x=1".to_owned()),
            }
        );
        assert!(matches!(
            route_request(&root, "GET", "/api/node:/v1"),
            GatewayResolution::BadRequest(_)
        ));
        assert_eq!(
            service_target(&root, "GET", "/api/directoryfoo/x?x=1"),
            "/directoryfoo/x?x=1"
        );
    }

    #[test]
    fn directory_json_lists_enabled_entries_without_upstream_and_escapes_text() {
        let snapshot = RouteSnapshot::build(
            3,
            vec![
                ServiceGroup {
                    group_id: "off".to_owned(),
                    name: "Off".to_owned(),
                    visibility: Visibility::Local,
                    enabled: false,
                    health_check: None,
                    entries: vec![http_entry("off-api", "/off/", "127.0.0.1:80")],
                },
                ServiceGroup {
                    group_id: "web".to_owned(),
                    name: "Web \"quoted\"".to_owned(),
                    visibility: Visibility::Shared,
                    enabled: true,
                    health_check: None,
                    entries: vec![
                        http_entry("api", "/web/", "127.0.0.1:80"),
                        ServiceEntry {
                            ws: None,
                            entry_id: "ssh".to_owned(),
                            name: "SSH".to_owned(),
                            endpoint_type: EndpointType::TcpPort,
                            endpoint: None,
                            upstream: Upstream::parse("127.0.0.1:22", EndpointType::TcpPort, "ssh")
                                .expect("valid tcp upstream"),
                            visibility: None,
                            auth: false,
                            health_check: None,
                        },
                    ],
                },
            ],
        )
        .expect("valid snapshot");
        let json = render_directory_json(&snapshot);
        assert!(json.starts_with("{\"snapshot_version\":3,\"services\":["));
        assert!(!json.contains("off-api"));
        assert!(!json.contains("upstream"));
        assert!(json.contains("\"group_name\":\"Web \\\"quoted\\\"\""));
        assert!(json.contains("\"endpoint\":\"/web/\""));
        assert!(json.contains("\"entry_id\":\"ssh\""));
        assert!(!json.contains("\"endpoint_type\":\"tcp_port\",\"endpoint\""));
    }

    #[test]
    fn directory_json_matches_golden_compact_output() {
        // Golden outputs captured from the pre-serde_json implementation; the
        // serialized bytes must stay identical (field names, field order,
        // compact separators, enabled filtering, tcp omitting endpoint).
        let empty = RouteSnapshot::build(0, Vec::new()).expect("empty snapshot");
        assert_eq!(
            render_directory_json(&empty),
            "{\"snapshot_version\":0,\"services\":[]}"
        );

        let disabled = RouteSnapshot::build(
            1,
            vec![ServiceGroup {
                group_id: "off".to_owned(),
                name: "Off".to_owned(),
                visibility: Visibility::Local,
                enabled: false,
                health_check: None,
                entries: vec![http_entry("a", "/a/", "127.0.0.1:80")],
            }],
        )
        .expect("disabled snapshot");
        assert_eq!(
            render_directory_json(&disabled),
            "{\"snapshot_version\":1,\"services\":[]}"
        );

        let rich = RouteSnapshot::build(
            7,
            vec![
                ServiceGroup {
                    group_id: "zeta".to_owned(),
                    name: "Zeta <unsafe> & \"quoted\" \\slash中文😀".to_owned(),
                    visibility: Visibility::Shared,
                    enabled: true,
                    health_check: None,
                    entries: vec![
                        http_entry("b-api", "/中文/", "127.0.0.1:8080"),
                        ServiceEntry {
                            ws: None,
                            entry_id: "a-ssh".to_owned(),
                            name: "SSH 22".to_owned(),
                            endpoint_type: EndpointType::TcpPort,
                            endpoint: None,
                            upstream: Upstream::parse(
                                "127.0.0.1:22",
                                EndpointType::TcpPort,
                                "a-ssh",
                            )
                            .expect("valid tcp upstream"),
                            visibility: None,
                            auth: false,
                            health_check: None,
                        },
                    ],
                },
                ServiceGroup {
                    group_id: "alpha".to_owned(),
                    name: "Alpha 'single' / 中文".to_owned(),
                    visibility: Visibility::Local,
                    enabled: true,
                    health_check: None,
                    entries: vec![http_entry("z", "/z/", "http://127.0.0.1:9000/base/")],
                },
            ],
        )
        .expect("rich snapshot");
        assert_eq!(
            render_directory_json(&rich),
            "{\"snapshot_version\":7,\"services\":[{\"entry_id\":\"z\",\"name\":\"Entry z\",\"endpoint_type\":\"http_path\",\"endpoint\":\"/z/\",\"group_id\":\"alpha\",\"group_name\":\"Alpha 'single' / 中文\"},{\"entry_id\":\"a-ssh\",\"name\":\"SSH 22\",\"endpoint_type\":\"tcp_port\",\"group_id\":\"zeta\",\"group_name\":\"Zeta <unsafe> & \\\"quoted\\\" \\\\slash中文😀\"},{\"entry_id\":\"b-api\",\"name\":\"Entry b-api\",\"endpoint_type\":\"http_path\",\"endpoint\":\"/中文/\",\"group_id\":\"zeta\",\"group_name\":\"Zeta <unsafe> & \\\"quoted\\\" \\\\slash中文😀\"}]}"
        );
    }

    #[test]
    fn directory_json_escapes_quotes_backslashes_controls_and_unicode() {
        use super::{DirectoryOutput, DirectoryServiceEntry};
        let output = DirectoryOutput {
            snapshot_version: 2,
            services: vec![DirectoryServiceEntry {
                entry_id: "e",
                name: "a\"b\\c/d\n\r\t\u{08}\u{0c}\u{01}\u{7f}中文😀",
                endpoint_type: "tcp_port",
                endpoint: None,
                group_id: "g",
                group_name: "n",
            }],
        };
        let json = serde_json::to_string(&output).expect("serialize directory output");
        assert_eq!(
            json,
            "{\"snapshot_version\":2,\"services\":[{\"entry_id\":\"e\",\"name\":\"a\\\"b\\\\c/d\\n\\r\\t\\b\\f\\u0001\u{7f}中文😀\",\"endpoint_type\":\"tcp_port\",\"group_id\":\"g\",\"group_name\":\"n\"}]}"
        );
        let parsed: serde_json::Value = serde_json::from_str(&json).expect("output parses as JSON");
        assert_eq!(parsed["services"][0]["name"], output.services[0].name);
        assert!(parsed["services"][0].get("endpoint").is_none());
    }

    #[test]
    fn raw_target_preserves_percent_case_slashes_and_query_order() {
        let snapshot = snapshot_with(&[("ollama", "/v1/", "http://127.0.0.1:8080/base/")]);
        assert_eq!(
            service_target(&snapshot, "GET", "/api/v1/a%2fb?b=2&a=1&b=1"),
            "/base/a%2fb?b=2&a=1&b=1"
        );
        assert_eq!(
            service_target(&snapshot, "GET", "/api/v1/a%2Fb"),
            "/base/a%2Fb"
        );
        assert_eq!(
            service_target(&snapshot, "GET", "/api/v1//a?k=%zz"),
            "/base//a?k=%zz"
        );
        assert_eq!(service_target(&snapshot, "GET", "/api/v1/x?"), "/base/x?");
    }

    fn tcp_entry(entry_id: &str, upstream: &str) -> ServiceEntry {
        ServiceEntry {
            ws: None,
            entry_id: entry_id.to_owned(),
            name: format!("Entry {entry_id}"),
            endpoint_type: EndpointType::TcpPort,
            endpoint: None,
            upstream: Upstream::parse(upstream, EndpointType::TcpPort, entry_id)
                .expect("valid tcp upstream"),
            visibility: None,
            auth: false,
            health_check: None,
        }
    }

    fn tcp_snapshot(groups: Vec<(&str, bool, Vec<ServiceEntry>)>) -> RouteSnapshot {
        let built = groups
            .into_iter()
            .map(|(group_id, enabled, entries)| ServiceGroup {
                group_id: group_id.to_owned(),
                name: format!("Group {group_id}"),
                visibility: Visibility::Local,
                enabled,
                health_check: None,
                entries,
            })
            .collect();
        RouteSnapshot::build(7, built).expect("valid snapshot")
    }

    #[test]
    fn tcp_path_classification_grammar() {
        assert_eq!(
            classify_tcp_path("/tcp/web"),
            Some(TcpPath::Local { service_id: "web" })
        );
        assert_eq!(
            classify_tcp_path("/tcp/a/b/c"),
            Some(TcpPath::Local {
                service_id: "a/b/c"
            })
        );
        assert_eq!(classify_tcp_path("/tcp/"), Some(TcpPath::NotFound));
        // Bare `/tcp` and lookalike paths are outside the family.
        assert_eq!(classify_tcp_path("/tcp"), None);
        assert_eq!(classify_tcp_path("/tcpfoo"), None);
        assert_eq!(
            classify_tcp_path("/tcp/node:gpu/v1"),
            Some(TcpPath::Remote {
                node_ref: "gpu",
                service_id: "v1"
            })
        );
        assert_eq!(
            classify_tcp_path("/tcp/node:gpu/a/b"),
            Some(TcpPath::Remote {
                node_ref: "gpu",
                service_id: "a/b"
            })
        );
        // Missing separator or empty service id is a 404 shape.
        assert_eq!(classify_tcp_path("/tcp/node:gpu"), Some(TcpPath::NotFound));
        assert_eq!(classify_tcp_path("/tcp/node:gpu/"), Some(TcpPath::NotFound));
        // Malformed node references mirror the `/api/node:` shape rule.
        assert_eq!(
            classify_tcp_path("/tcp/node:"),
            Some(TcpPath::InvalidNodeRef)
        );
        assert_eq!(
            classify_tcp_path("/tcp/node:/v1"),
            Some(TcpPath::InvalidNodeRef)
        );
        assert_eq!(
            classify_tcp_path("/tcp/node:a:b/v1"),
            Some(TcpPath::InvalidNodeRef)
        );
        // The node form takes precedence over the local form.
        assert_eq!(classify_tcp_path("/tcp/node:gpu"), Some(TcpPath::NotFound));
    }

    #[test]
    fn local_tcp_redirect_resolves_enabled_tcp_entries_only() {
        let snapshot = tcp_snapshot(vec![
            ("web", true, vec![tcp_entry("web", "127.0.0.1:18080")]),
            ("off", false, vec![tcp_entry("off-tcp", "127.0.0.1:18081")]),
            (
                "mix",
                true,
                vec![
                    http_entry("http-entry", "/h/", "127.0.0.1:8080"),
                    tcp_entry("tcp-mix", "[::1]:18082"),
                ],
            ),
        ]);
        // The query string is ignored for the redirect.
        assert_eq!(
            route_request(&snapshot, "GET", "/tcp/web?x=1%zz&y=2"),
            GatewayResolution::TcpRedirect {
                location: "http://127.0.0.1:18080/".to_owned(),
            }
        );
        // IPv6 upstreams keep the bracketed authority form.
        assert_eq!(
            route_request(&snapshot, "GET", "/tcp/tcp-mix"),
            GatewayResolution::TcpRedirect {
                location: "http://[::1]:18082/".to_owned(),
            }
        );
        // Declared hostnames are preserved verbatim.
        let named = tcp_snapshot(vec![(
            "web",
            true,
            vec![tcp_entry("web", "localhost:18080")],
        )]);
        assert_eq!(
            route_request(&named, "GET", "/tcp/web"),
            GatewayResolution::TcpRedirect {
                location: "http://localhost:18080/".to_owned(),
            }
        );
        // http_path entries, disabled groups and unknown ids never redirect.
        assert_eq!(
            route_request(&snapshot, "GET", "/tcp/http-entry"),
            GatewayResolution::NotFound
        );
        assert_eq!(
            route_request(&snapshot, "GET", "/tcp/off-tcp"),
            GatewayResolution::NotFound
        );
        assert_eq!(
            route_request(&snapshot, "GET", "/tcp/missing"),
            GatewayResolution::NotFound
        );
        assert_eq!(
            route_request(&snapshot, "GET", "/tcp/"),
            GatewayResolution::NotFound
        );
        // Bare `/tcp` is outside the family for every method.
        assert_eq!(
            route_request(&snapshot, "GET", "/tcp"),
            GatewayResolution::NotFound
        );
        assert_eq!(
            route_request(&snapshot, "POST", "/tcp"),
            GatewayResolution::NotFound
        );
        // Non-GET methods on the family reuse the reserved 405 response.
        assert_eq!(
            route_request(&snapshot, "POST", "/tcp/web"),
            GatewayResolution::MethodNotAllowed
        );
        assert_eq!(
            route_request(&snapshot, "HEAD", "/tcp/web"),
            GatewayResolution::MethodNotAllowed
        );
    }

    #[test]
    fn local_tcp_redirect_matches_raw_entry_ids_exactly() {
        let snapshot = tcp_snapshot(vec![(
            "slash",
            true,
            vec![
                tcp_entry("web/ui", "127.0.0.1:18080"),
                tcp_entry("node:gpu", "127.0.0.1:18083"),
            ],
        )]);
        // The raw remainder may contain slashes and is matched exactly.
        assert_eq!(
            route_request(&snapshot, "GET", "/tcp/web/ui"),
            GatewayResolution::TcpRedirect {
                location: "http://127.0.0.1:18080/".to_owned(),
            }
        );
        assert_eq!(
            route_request(&snapshot, "GET", "/tcp/web"),
            GatewayResolution::NotFound
        );
        // The node: prefix takes precedence over a local entry with that id.
        assert!(matches!(
            route_request(&snapshot, "GET", "/tcp/node:gpu/x"),
            GatewayResolution::TcpRemote { .. }
        ));
    }

    #[test]
    fn remote_tcp_redirect_shape_and_method_rules() {
        let snapshot = tcp_snapshot(vec![(
            "web",
            true,
            vec![tcp_entry("web", "127.0.0.1:18080")],
        )]);
        // The query string is split off and ignored.
        assert_eq!(
            route_request(&snapshot, "GET", "/tcp/node:gpu/v1?x=1"),
            GatewayResolution::TcpRemote {
                node_ref: "gpu".to_owned(),
                service_id: "v1".to_owned(),
            }
        );
        // Raw service ids keep percent escapes verbatim.
        assert_eq!(
            route_request(&snapshot, "GET", "/tcp/node:gpu/a%2Fb"),
            GatewayResolution::TcpRemote {
                node_ref: "gpu".to_owned(),
                service_id: "a%2Fb".to_owned(),
            }
        );
        assert_eq!(
            route_request(&snapshot, "POST", "/tcp/node:gpu/v1"),
            GatewayResolution::MethodNotAllowed
        );
        // Malformed node references mirror the `/api/node:` 400 rule.
        assert!(matches!(
            route_request(&snapshot, "GET", "/tcp/node:/v1"),
            GatewayResolution::BadRequest(TargetError::InvalidPath)
        ));
        assert!(matches!(
            route_request(&snapshot, "GET", "/tcp/node:a:b/v1"),
            GatewayResolution::BadRequest(TargetError::InvalidPath)
        ));
        // Missing separator or empty service id is a plain 404.
        assert_eq!(
            route_request(&snapshot, "GET", "/tcp/node:gpu"),
            GatewayResolution::NotFound
        );
        assert_eq!(
            route_request(&snapshot, "GET", "/tcp/node:gpu/"),
            GatewayResolution::NotFound
        );
        // Fragments stay rejected by the shared target parser.
        assert!(matches!(
            route_request(&snapshot, "GET", "/tcp/web#frag"),
            GatewayResolution::BadRequest(TargetError::FragmentNotAllowed)
        ));
    }
}
