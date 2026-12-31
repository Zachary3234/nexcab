//! TOML parsing and validation for local service group files.

use std::collections::BTreeSet;

use nexcab_core::{
    EndpointType, HealthCheck, ServiceEntry, ServiceGroup, ValidationError, Visibility,
    WebSocketPolicy, is_service_entry_path_segment,
};
use toml_edit::{DocumentMut, Item, Table, Value};

use super::{ServiceError, map_validation_error};

const ROOT_KEYS: [&str; 5] = ["name", "visibility", "enabled", "health_check", "entries"];
const ENTRY_KEYS: [&str; 12] = [
    "id",
    "name",
    "endpoint_type",
    "endpoint",
    "upstream",
    "visibility",
    "auth",
    "health_check",
    "websocket",
    "ws_allowed_origins",
    "ws_subprotocols",
    "ws_allow_missing_origin",
];
const HEALTH_KEYS_HTTP: [&str; 2] = ["type", "path"];
const HEALTH_KEYS_TCP: [&str; 3] = ["type", "port", "payload"];

/// Parses and validates one service group TOML document.
///
/// Unknown keys, wrong value types, invalid field combinations, and domain
/// validation failures are rejected. Cross-group conflicts are checked when a
/// full route snapshot is built.
pub fn parse_service_group(group_id: &str, content: &str) -> Result<ServiceGroup, ServiceError> {
    parse_group(group_id, content, super::ServiceLayout::Flat)
}

pub(crate) fn parse_group(
    group_id: &str,
    content: &str,
    layout: super::ServiceLayout,
) -> Result<ServiceGroup, ServiceError> {
    layout.validate_group(group_id)?;
    let document = content
        .parse::<DocumentMut>()
        .map_err(|error| ServiceError::Parse {
            group_id: group_id.to_owned(),
            message: error.to_string(),
        })?;
    let table = document.as_table();
    reject_unknown_keys(
        table.iter().map(|(key, _)| key),
        &ROOT_KEYS,
        group_id,
        "root",
    )?;

    let mut name: Option<String> = None;
    let mut visibility: Option<Visibility> = None;
    let mut enabled: Option<bool> = None;
    let mut health_check: Option<HealthCheck> = None;
    let mut entries: Option<Vec<ServiceEntry>> = None;

    for (key, item) in table.iter() {
        match key {
            "name" => {
                name = Some(expect_string(item, group_id, "name")?);
            }
            "visibility" => {
                visibility = Some(parse_visibility(
                    &expect_string(item, group_id, "visibility")?,
                    group_id,
                )?);
            }
            "enabled" => {
                enabled = Some(expect_bool(item, group_id, "enabled")?);
            }
            "health_check" => {
                health_check = Some(parse_health_check_item(item, group_id)?);
            }
            "entries" => {
                entries = Some(parse_entries(item, group_id, layout)?);
            }
            _ => unreachable!("unknown root keys were rejected"),
        }
    }

    let entries = entries.ok_or_else(|| ServiceError::InvalidConfig {
        group_id: group_id.to_owned(),
        reason: "missing required field 'entries'".to_owned(),
    })?;
    let group = ServiceGroup {
        group_id: group_id.to_owned(),
        name: name.unwrap_or_else(|| group_id.to_owned()),
        visibility: visibility.unwrap_or(Visibility::Local),
        enabled: enabled.unwrap_or(true),
        health_check,
        entries,
    };
    group
        .validate()
        .map_err(|error| map_validation_error(group_id, error))?;
    Ok(group)
}

/// Rewrites the root `enabled` flag of an already-valid service document while
/// preserving the remaining formatting and comments.
pub fn render_enabled_update(
    group_id: &str,
    content: &str,
    enabled: bool,
) -> Result<String, ServiceError> {
    let updated = rewrite_enabled(group_id, content, enabled)?;
    parse_service_group(group_id, &updated)?;
    Ok(updated)
}

pub(crate) fn rewrite_enabled(
    group_id: &str,
    content: &str,
    enabled: bool,
) -> Result<String, ServiceError> {
    let mut document = content
        .parse::<DocumentMut>()
        .map_err(|error| ServiceError::Parse {
            group_id: group_id.to_owned(),
            message: error.to_string(),
        })?;
    let table = document.as_table_mut();
    drop(table.remove("enabled"));
    table.insert("enabled", toml_edit::value(enabled));
    Ok(document.to_string())
}

fn reject_unknown_keys<'a>(
    keys: impl Iterator<Item = &'a str>,
    allowed: &[&str],
    group_id: &str,
    location: &str,
) -> Result<(), ServiceError> {
    for key in keys {
        if !allowed.contains(&key) {
            return Err(ServiceError::InvalidConfig {
                group_id: group_id.to_owned(),
                reason: format!("unknown field {key:?} in {location}"),
            });
        }
    }
    Ok(())
}

fn invalid(group_id: &str, reason: impl Into<String>) -> ServiceError {
    ServiceError::InvalidConfig {
        group_id: group_id.to_owned(),
        reason: reason.into(),
    }
}

fn expect_string(item: &Item, group_id: &str, field: &str) -> Result<String, ServiceError> {
    item.as_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid(group_id, format!("field {field:?} must be a string")))
}

fn expect_bool(item: &Item, group_id: &str, field: &str) -> Result<bool, ServiceError> {
    item.as_bool()
        .ok_or_else(|| invalid(group_id, format!("field {field:?} must be a boolean")))
}

fn expect_value_string(value: &Value, group_id: &str, field: &str) -> Result<String, ServiceError> {
    value
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| invalid(group_id, format!("field {field:?} must be a string")))
}

fn expect_value_bool(value: &Value, group_id: &str, field: &str) -> Result<bool, ServiceError> {
    value
        .as_bool()
        .ok_or_else(|| invalid(group_id, format!("field {field:?} must be a boolean")))
}

fn expect_value_string_array(
    value: &Value,
    group_id: &str,
    field: &str,
) -> Result<Vec<String>, ServiceError> {
    let array = value.as_array().ok_or_else(|| {
        invalid(
            group_id,
            format!("field {field:?} must be an array of strings"),
        )
    })?;
    let mut items = Vec::new();
    for item in array.iter() {
        items.push(expect_value_string(item, group_id, field)?);
    }
    Ok(items)
}

fn parse_visibility(value: &str, group_id: &str) -> Result<Visibility, ServiceError> {
    Visibility::parse(value).ok_or_else(|| ServiceError::Validation {
        group_id: group_id.to_owned(),
        error: ValidationError::InvalidVisibility {
            value: value.to_owned(),
        },
    })
}

fn parse_entries(
    item: &Item,
    group_id: &str,
    layout: super::ServiceLayout,
) -> Result<Vec<ServiceEntry>, ServiceError> {
    let strict_index = |index| (layout == super::ServiceLayout::Tree).then_some(index + 1);
    match item {
        Item::ArrayOfTables(tables) => {
            let mut entries = Vec::new();
            for (index, table) in tables.iter().enumerate() {
                entries.push(parse_entry_table(table, group_id, strict_index(index))?);
            }
            Ok(entries)
        }
        Item::Value(Value::Array(values)) => {
            let mut entries = Vec::new();
            for (index, value) in values.iter().enumerate() {
                let Value::InlineTable(table) = value else {
                    return Err(invalid(
                        group_id,
                        "entries array elements must be inline tables",
                    ));
                };
                entries.push(parse_entry_pairs(
                    table.iter(),
                    group_id,
                    strict_index(index),
                )?);
            }
            Ok(entries)
        }
        _ => Err(invalid(
            group_id,
            "field \"entries\" must be an array of tables",
        )),
    }
}

fn parse_entry_table(
    table: &Table,
    group_id: &str,
    strict_index: Option<usize>,
) -> Result<ServiceEntry, ServiceError> {
    let mut pairs = Vec::new();
    for (key, item) in table.iter() {
        let Some(value) = item.as_value() else {
            return Err(invalid(
                group_id,
                format!("entry field {key:?} must be a scalar or inline value"),
            ));
        };
        pairs.push((key, value));
    }
    parse_entry_pairs(pairs.into_iter(), group_id, strict_index)
}

fn parse_entry_pairs<'a>(
    pairs: impl Iterator<Item = (&'a str, &'a Value)>,
    group_id: &str,
    strict_index: Option<usize>,
) -> Result<ServiceEntry, ServiceError> {
    let mut seen = BTreeSet::new();
    let mut id: Option<String> = None;
    let mut name: Option<String> = None;
    let mut endpoint_type_text: Option<String> = None;
    let mut endpoint: Option<String> = None;
    let mut upstream: Option<String> = None;
    let mut visibility: Option<Visibility> = None;
    let mut auth: Option<bool> = None;
    let mut health_check: Option<HealthCheck> = None;
    let mut websocket: Option<bool> = None;
    let mut ws_allowed_origins: Option<Vec<String>> = None;
    let mut ws_subprotocols: Option<Vec<String>> = None;
    let mut ws_allow_missing_origin: Option<bool> = None;

    for (key, value) in pairs {
        if !ENTRY_KEYS.contains(&key) {
            return Err(invalid(group_id, format!("unknown field {key:?} in entry")));
        }
        if !seen.insert(key) {
            return Err(invalid(
                group_id,
                format!("duplicate field {key:?} in entry"),
            ));
        }
        match key {
            "id" => id = Some(expect_value_string(value, group_id, "entry.id")?),
            "name" => name = Some(expect_value_string(value, group_id, "entry.name")?),
            "endpoint_type" => {
                endpoint_type_text =
                    Some(expect_value_string(value, group_id, "entry.endpoint_type")?);
            }
            "endpoint" => endpoint = Some(expect_value_string(value, group_id, "entry.endpoint")?),
            "upstream" => upstream = Some(expect_value_string(value, group_id, "entry.upstream")?),
            "visibility" => {
                let text = expect_value_string(value, group_id, "entry.visibility")?;
                visibility = Some(parse_visibility(&text, group_id)?);
            }
            "auth" => auth = Some(expect_value_bool(value, group_id, "entry.auth")?),
            "health_check" => {
                health_check = Some(parse_health_check_value(value, group_id)?);
            }
            "websocket" => websocket = Some(expect_value_bool(value, group_id, "entry.websocket")?),
            "ws_allowed_origins" => {
                ws_allowed_origins = Some(expect_value_string_array(
                    value,
                    group_id,
                    "entry.ws_allowed_origins",
                )?);
            }
            "ws_subprotocols" => {
                ws_subprotocols = Some(expect_value_string_array(
                    value,
                    group_id,
                    "entry.ws_subprotocols",
                )?);
            }
            "ws_allow_missing_origin" => {
                ws_allow_missing_origin = Some(expect_value_bool(
                    value,
                    group_id,
                    "entry.ws_allow_missing_origin",
                )?);
            }
            _ => unreachable!("unknown entry keys were rejected"),
        }
    }

    let entry_id = id.ok_or_else(|| invalid(group_id, "missing required entry field \"id\""))?;
    if let Some(index) = strict_index
        && !is_service_entry_path_segment(&entry_id)
    {
        return Err(invalid(
            group_id,
            format!(
                "entry {index} id {entry_id:?} must be 1..=128 ASCII letters, digits, dot, underscore or hyphen and start with a letter or digit"
            ),
        ));
    }
    let endpoint_type_text = endpoint_type_text
        .ok_or_else(|| invalid(group_id, "missing required entry field \"endpoint_type\""))?;
    let endpoint_type =
        EndpointType::parse(&endpoint_type_text).ok_or_else(|| ServiceError::Validation {
            group_id: group_id.to_owned(),
            error: ValidationError::InvalidEndpointType {
                entry_id: entry_id.clone(),
                value: endpoint_type_text,
            },
        })?;
    let upstream_text =
        upstream.ok_or_else(|| invalid(group_id, "missing required entry field \"upstream\""))?;

    if endpoint_type == EndpointType::TcpPort {
        if endpoint.is_some() {
            return Err(ServiceError::Validation {
                group_id: group_id.to_owned(),
                error: ValidationError::UnexpectedEndpoint {
                    entry_id: entry_id.clone(),
                },
            });
        }
        if auth.is_some() {
            return Err(invalid(
                group_id,
                format!("tcp_port entry {entry_id:?} must not declare auth"),
            ));
        }
        if websocket.is_some()
            || ws_allowed_origins.is_some()
            || ws_subprotocols.is_some()
            || ws_allow_missing_origin.is_some()
        {
            return Err(invalid(
                group_id,
                format!("tcp_port entry {entry_id:?} must not declare WebSocket fields"),
            ));
        }
    } else if endpoint.is_none() {
        return Err(ServiceError::Validation {
            group_id: group_id.to_owned(),
            error: ValidationError::MissingEndpoint {
                entry_id: entry_id.clone(),
            },
        });
    }

    let parsed_upstream = nexcab_core::Upstream::parse(&upstream_text, endpoint_type, &entry_id)
        .map_err(|error| map_validation_error(group_id, error))?;
    let ws = if websocket.unwrap_or(false) {
        Some(WebSocketPolicy {
            allowed_origins: ws_allowed_origins.unwrap_or_default(),
            allow_missing_origin: ws_allow_missing_origin.unwrap_or(false),
            subprotocols: ws_subprotocols.unwrap_or_default(),
        })
    } else {
        if ws_allowed_origins.is_some()
            || ws_subprotocols.is_some()
            || ws_allow_missing_origin.is_some()
        {
            return Err(invalid(
                group_id,
                format!(
                    "entry {entry_id:?} declares WebSocket policy fields without \"websocket = true\""
                ),
            ));
        }
        None
    };
    let entry = ServiceEntry {
        entry_id: entry_id.clone(),
        name: name.unwrap_or(entry_id),
        endpoint_type,
        endpoint,
        upstream: parsed_upstream,
        visibility,
        auth: auth.unwrap_or(false),
        health_check,
        ws,
    };
    entry
        .validate()
        .map_err(|error| map_validation_error(group_id, error))?;
    Ok(entry)
}

fn parse_health_check_item(item: &Item, group_id: &str) -> Result<HealthCheck, ServiceError> {
    match item {
        Item::Table(table) => {
            let mut pairs = Vec::new();
            for (key, item) in table.iter() {
                let Some(value) = item.as_value() else {
                    return Err(invalid(
                        group_id,
                        format!("health_check field {key:?} must be a scalar value"),
                    ));
                };
                pairs.push((key, value));
            }
            parse_health_check_pairs(pairs.into_iter(), group_id)
        }
        Item::Value(Value::InlineTable(table)) => parse_health_check_pairs(table.iter(), group_id),
        _ => Err(invalid(
            group_id,
            "field \"health_check\" must be a table or inline table",
        )),
    }
}

fn parse_health_check_value(value: &Value, group_id: &str) -> Result<HealthCheck, ServiceError> {
    let Value::InlineTable(table) = value else {
        return Err(invalid(
            group_id,
            "field \"health_check\" must be an inline table",
        ));
    };
    parse_health_check_pairs(table.iter(), group_id)
}

fn parse_health_check_pairs<'a>(
    pairs: impl Iterator<Item = (&'a str, &'a Value)>,
    group_id: &str,
) -> Result<HealthCheck, ServiceError> {
    let pairs: Vec<(&str, &Value)> = pairs.collect();
    let kind = pairs
        .iter()
        .find_map(|(key, value)| (*key == "type").then_some(*value))
        .ok_or_else(|| invalid(group_id, "health_check is missing required field \"type\""))?;
    let kind = expect_value_string(kind, group_id, "health_check.type")?;
    match kind.as_str() {
        "http" => {
            reject_unknown_keys(
                pairs.iter().map(|(key, _)| *key),
                &HEALTH_KEYS_HTTP,
                group_id,
                "health_check",
            )?;
            let path = pairs
                .iter()
                .find_map(|(key, value)| (*key == "path").then_some(*value))
                .ok_or_else(|| invalid(group_id, "http health_check requires \"path\""))?;
            Ok(HealthCheck::Http {
                path: expect_value_string(path, group_id, "health_check.path")?,
            })
        }
        "tcp" => {
            reject_unknown_keys(
                pairs.iter().map(|(key, _)| *key),
                &HEALTH_KEYS_TCP,
                group_id,
                "health_check",
            )?;
            let port_value = pairs
                .iter()
                .find_map(|(key, value)| (*key == "port").then_some(*value))
                .ok_or_else(|| invalid(group_id, "tcp health_check requires \"port\""))?;
            let port_integer = port_value
                .as_integer()
                .ok_or_else(|| invalid(group_id, "health_check.port must be an integer"))?;
            let port = u16::try_from(port_integer)
                .map_err(|_| invalid(group_id, "health_check.port must be between 1 and 65535"))?;
            let payload = match pairs
                .iter()
                .find_map(|(key, value)| (*key == "payload").then_some(*value))
            {
                Some(value) => Some(expect_value_string(
                    value,
                    group_id,
                    "health_check.payload",
                )?),
                None => None,
            };
            Ok(HealthCheck::Tcp { port, payload })
        }
        _ => Err(invalid(
            group_id,
            format!("health_check.type must be 'http' or 'tcp', got {kind:?}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    use nexcab_core::{EndpointType, HealthCheck, Visibility};

    use super::{parse_service_group, render_enabled_update};

    const VALID: &str = r#"
# Group comment
name = "Ollama"
visibility = "shared"
enabled = true

[health_check]
type = "http"
path = "/health"

[[entries]]
id = "api"
name = "Ollama API"
endpoint_type = "http_path"
endpoint = "/ollama/"
upstream = "http://127.0.0.1:11434/v1/"
visibility = "local"
auth = true
health_check = { type = "tcp", port = 11434, payload = "ping" }

[[entries]]
id = "ssh"
endpoint_type = "tcp_port"
upstream = "127.0.0.1:22"
"#;

    #[test]
    fn parses_full_group_document() {
        let group = parse_service_group("ollama", VALID).expect("valid document");
        assert_eq!(group.group_id, "ollama");
        assert_eq!(group.name, "Ollama");
        assert_eq!(group.visibility, Visibility::Shared);
        assert!(group.enabled);
        assert_eq!(
            group.health_check,
            Some(HealthCheck::Http {
                path: "/health".to_owned()
            })
        );
        assert_eq!(group.entries.len(), 2);
        let api = &group.entries[0];
        assert_eq!(api.entry_id, "api");
        assert_eq!(api.endpoint_type, EndpointType::HttpPath);
        assert_eq!(api.endpoint.as_deref(), Some("/ollama/"));
        assert_eq!(api.upstream.path(), Some("/v1/"));
        assert_eq!(api.visibility, Some(Visibility::Local));
        assert!(api.auth);
        assert_eq!(
            api.health_check,
            Some(HealthCheck::Tcp {
                port: 11434,
                payload: Some("ping".to_owned())
            })
        );
        let ssh = &group.entries[1];
        assert_eq!(ssh.name, "ssh");
        assert_eq!(ssh.endpoint_type, EndpointType::TcpPort);
        assert_eq!(ssh.endpoint, None);
        assert!(!ssh.auth);
    }

    #[test]
    fn applies_documented_defaults() {
        let group = parse_service_group(
            "web",
            r#"
[[entries]]
id = "api"
endpoint_type = "http_path"
endpoint = "/api/"
upstream = "127.0.0.1:8080"
"#,
        )
        .expect("valid document");
        assert_eq!(group.name, "web");
        assert_eq!(group.visibility, Visibility::Local);
        assert!(group.enabled);
        assert_eq!(group.entries[0].name, "api");
        assert!(!group.entries[0].auth);
        assert_eq!(group.entries[0].ws, None);
    }

    #[test]
    fn parses_websocket_policy_fields() {
        let group = parse_service_group(
            "ws",
            r#"
[[entries]]
id = "rt"
endpoint_type = "http_path"
endpoint = "/rt/"
upstream = "127.0.0.1:9001"
websocket = true
ws_allowed_origins = ["http://127.0.0.1:5080", "https://localhost"]
ws_subprotocols = ["chat"]
ws_allow_missing_origin = true
"#,
        )
        .expect("valid websocket document");
        let entry = &group.entries[0];
        let ws = entry.ws.as_ref().expect("websocket policy present");
        assert_eq!(
            ws.allowed_origins,
            vec![
                "http://127.0.0.1:5080".to_owned(),
                "https://localhost".to_owned()
            ]
        );
        assert_eq!(ws.subprotocols, vec!["chat".to_owned()]);
        assert!(ws.allow_missing_origin);
    }

    #[test]
    fn websocket_enabled_without_policy_fields_uses_defaults() {
        let group = parse_service_group(
            "ws",
            r#"
[[entries]]
id = "rt"
endpoint_type = "http_path"
endpoint = "/rt/"
upstream = "127.0.0.1:9001"
websocket = true
"#,
        )
        .expect("valid document");
        let ws = group.entries[0]
            .ws
            .as_ref()
            .expect("websocket policy present");
        assert!(ws.allowed_origins.is_empty());
        assert!(ws.subprotocols.is_empty());
        assert!(!ws.allow_missing_origin);
    }

    #[test]
    fn rejects_websocket_misconfigurations() {
        let cases = [
            // WS policy fields without enabling websocket.
            "entries = [ { id = \"a\", endpoint_type = \"http_path\", endpoint = \"/a\", upstream = \"127.0.0.1:80\", ws_allowed_origins = [\"http://x\"] } ]",
            // WebSocket fields on a tcp_port entry.
            "entries = [ { id = \"a\", endpoint_type = \"tcp_port\", upstream = \"127.0.0.1:22\", websocket = true } ]",
            "entries = [ { id = \"a\", endpoint_type = \"tcp_port\", upstream = \"127.0.0.1:22\", ws_subprotocols = [\"x\"] } ]",
            // Malformed origin value rejected by core validation.
            "entries = [ { id = \"a\", endpoint_type = \"http_path\", endpoint = \"/a\", upstream = \"127.0.0.1:80\", websocket = true, ws_allowed_origins = [\"not-an-origin\"] } ]",
            // Non-array origins value.
            "entries = [ { id = \"a\", endpoint_type = \"http_path\", endpoint = \"/a\", upstream = \"127.0.0.1:80\", websocket = true, ws_allowed_origins = \"http://x\" } ]",
            // Non-boolean websocket value.
            "entries = [ { id = \"a\", endpoint_type = \"http_path\", endpoint = \"/a\", upstream = \"127.0.0.1:80\", websocket = \"yes\" } ]",
        ];
        for content in cases {
            assert!(
                parse_service_group("bad", content).is_err(),
                "expected invalid websocket document rejected: {content}"
            );
        }
    }

    #[test]
    fn supports_inline_entries_array() {
        let group = parse_service_group(
            "inline",
            r#"
entries = [
  { id = "api", endpoint_type = "http_path", endpoint = "/api/", upstream = "127.0.0.1:8080" },
]
"#,
        )
        .expect("valid inline document");
        assert_eq!(group.entries.len(), 1);
        assert_eq!(group.entries[0].entry_id, "api");
    }

    #[test]
    fn rejects_invalid_syntax_and_unknown_fields() {
        let cases = [
            "entries = [",
            "unknown = 1\nentries = []",
            "name = 1\nentries = []",
            "enabled = \"yes\"\nentries = []",
            "visibility = \"public\"\nentries = []",
            "entries = []",
            "entries = [ { id = \"a\", endpoint_type = \"http_path\", endpoint = \"/a\", upstream = \"127.0.0.1:80\", extra = 1 } ]",
            "entries = [ { id = \"a\", endpoint_type = \"http_path\", upstream = \"127.0.0.1:80\" } ]",
            "entries = [ { id = \"a\", endpoint_type = \"tcp_port\", endpoint = \"/x\", upstream = \"127.0.0.1:22\" } ]",
            "entries = [ { id = \"a\", endpoint_type = \"tcp_port\", upstream = \"127.0.0.1:22\", auth = false } ]",
            "entries = [ { id = \"a\", endpoint_type = \"http_path\", endpoint = \"/a\", upstream = \"127.0.0.1:80\", auth = \"yes\" } ]",
            "entries = [ { id = \"a\", endpoint_type = \"http_path\", endpoint = \"/a\", upstream = \"127.0.0.1:80\", visibility = \"public\" } ]",
            "entries = [ { id = \"a\", endpoint_type = \"udp\", upstream = \"127.0.0.1:80\" } ]",
            "entries = [ { id = \"a\", endpoint_type = \"http_path\", endpoint = \"/a\", upstream = \"192.168.1.2:80\" }, { id = \"a\", endpoint_type = \"http_path\", endpoint = \"/b\", upstream = \"127.0.0.1:80\" } ]",
        ];
        for content in cases {
            assert!(
                parse_service_group("bad", content).is_err(),
                "expected invalid document rejected: {content}"
            );
        }
    }

    #[test]
    fn rejects_invalid_health_checks() {
        let cases = [
            "health_check = 1\nentries = [{ id = \"a\", endpoint_type = \"tcp_port\", upstream = \"127.0.0.1:22\" }]",
            "health_check = { type = \"udp\" }\nentries = [{ id = \"a\", endpoint_type = \"tcp_port\", upstream = \"127.0.0.1:22\" }]",
            "health_check = { type = \"http\" }\nentries = [{ id = \"a\", endpoint_type = \"tcp_port\", upstream = \"127.0.0.1:22\" }]",
            "health_check = { type = \"http\", path = \"/h\", extra = 1 }\nentries = [{ id = \"a\", endpoint_type = \"tcp_port\", upstream = \"127.0.0.1:22\" }]",
            "health_check = { type = \"tcp\" }\nentries = [{ id = \"a\", endpoint_type = \"tcp_port\", upstream = \"127.0.0.1:22\" }]",
            "health_check = { type = \"tcp\", port = 0 }\nentries = [{ id = \"a\", endpoint_type = \"tcp_port\", upstream = \"127.0.0.1:22\" }]",
            "health_check = { type = \"tcp\", port = 70000 }\nentries = [{ id = \"a\", endpoint_type = \"tcp_port\", upstream = \"127.0.0.1:22\" }]",
        ];
        for content in cases {
            assert!(
                parse_service_group("bad", content).is_err(),
                "expected invalid health check rejected: {content}"
            );
        }
    }

    #[test]
    fn rejects_invalid_group_id_before_parsing() {
        assert!(parse_service_group("../escape", VALID).is_err());
        assert!(parse_service_group("", VALID).is_err());
    }

    #[test]
    fn enabled_update_preserves_other_content_and_validates() {
        let updated = render_enabled_update("ollama", VALID, false).expect("update enabled");
        assert!(updated.contains("# Group comment"));
        assert!(updated.contains("enabled = false"));
        let group = parse_service_group("ollama", &updated).expect("updated document valid");
        assert!(!group.enabled);
        assert_eq!(group.entries.len(), 2);
    }
}
