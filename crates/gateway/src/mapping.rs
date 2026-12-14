//! Raw HTTP request-target classification, route matching, URI mapping, and
//! local directory JSON rendering.
//!
//! All matching happens on the raw request path (no percent decoding or
//! dot-segment normalization). The gateway public prefix `/api` is removed
//! before matching service paths.

use std::fmt;

use nexcab_core::{EndpointType, RouteMatch, RouteSnapshot, Upstream, validate_http_path};

/// Public gateway route prefix.
pub const GATEWAY_PREFIX: &str = "/api";
/// Reserved public path for the local aggregated directory.
pub const RESERVED_DIRECTORY_PUBLIC: &str = "/api/directory";
/// Reserved public prefix for cross-node routing (CAB-014).
pub const RESERVED_NODE_PUBLIC_PREFIX: &str = "/api/node:";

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
    /// `/api/node:...` reserved for cross-node routing.
    NodeReserved,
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
    if path.starts_with(RESERVED_NODE_PUBLIC_PREFIX) {
        return PublicPath::NodeReserved;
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
}

/// Outcome of resolving one gateway request against a snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GatewayResolution {
    /// Reserved local directory JSON body.
    LocalDirectory {
        /// Rendered JSON body.
        json: String,
    },
    /// Reserved remote directory path (not implemented in CAB-008).
    DirectoryNotFound,
    /// Reserved cross-node path (CAB-014).
    NodeReserved,
    /// A local service match ready to forward.
    Service(ServiceRoute),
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
    }
}

/// Resolves one request against the snapshot following the CAB-008 contracts.
pub fn route_request(snapshot: &RouteSnapshot, method: &str, target: &str) -> GatewayResolution {
    let parsed = match parse_request_target(target) {
        Ok(parsed) => parsed,
        Err(error) => return GatewayResolution::BadRequest(error),
    };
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
        PublicPath::NodeReserved => GatewayResolution::NodeReserved,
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

/// Renders the local directory JSON for enabled service groups.
///
/// The output is deterministic (groups sorted by id, entries sorted by id),
/// includes HTTP and TCP service summaries, and never includes upstream
/// addresses.
pub fn render_directory_json(snapshot: &RouteSnapshot) -> String {
    let mut output = String::from("{\"snapshot_version\":");
    output.push_str(&snapshot.version().to_string());
    output.push_str(",\"services\":[");
    let mut first = true;
    for group in snapshot.groups() {
        if !group.enabled {
            continue;
        }
        for entry in &group.entries {
            if !first {
                output.push(',');
            }
            first = false;
            output.push_str("{\"entry_id\":");
            push_json_string(&mut output, &entry.entry_id);
            output.push_str(",\"name\":");
            push_json_string(&mut output, &entry.name);
            output.push_str(",\"endpoint_type\":");
            push_json_string(&mut output, entry.endpoint_type.as_str());
            if entry.endpoint_type == EndpointType::HttpPath {
                if let Some(endpoint) = &entry.endpoint {
                    output.push_str(",\"endpoint\":");
                    push_json_string(&mut output, endpoint);
                }
            }
            output.push_str(",\"group_id\":");
            push_json_string(&mut output, &group.group_id);
            output.push_str(",\"group_name\":");
            push_json_string(&mut output, &group.name);
            output.push('}');
        }
    }
    output.push_str("]}");
    output
}

fn push_json_string(output: &mut String, value: &str) {
    output.push('"');
    for character in value.chars() {
        match character {
            '"' => output.push_str("\\\""),
            '\\' => output.push_str("\\\\"),
            '\n' => output.push_str("\\n"),
            '\r' => output.push_str("\\r"),
            '\t' => output.push_str("\\t"),
            '\u{08}' => output.push_str("\\b"),
            '\u{0c}' => output.push_str("\\f"),
            character if (character as u32) < 0x20 => {
                output.push_str(&format!("\\u{:04x}", character as u32));
            }
            character => output.push(character),
        }
    }
    output.push('"');
}

/// Parses an upstream declaration (used by tests and adapters).
pub fn parse_upstream(raw: &str, entry_id: &str) -> Result<Upstream, String> {
    Upstream::parse(raw, EndpointType::HttpPath, entry_id).map_err(|error| error.to_string())
}

#[cfg(test)]
mod tests {
    use super::{
        GatewayResolution, PublicPath, TargetError, classify_public_path, parse_request_target,
        render_directory_json, route_request,
    };
    use nexcab_core::{
        EndpointType, RouteSnapshot, ServiceEntry, ServiceGroup, Upstream, Visibility,
    };

    fn http_entry(entry_id: &str, endpoint: &str, upstream: &str) -> ServiceEntry {
        ServiceEntry {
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
            PublicPath::NodeReserved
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
            route_request(&root, "POST", "/api/node:gpu/v1"),
            GatewayResolution::NodeReserved
        );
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
}
