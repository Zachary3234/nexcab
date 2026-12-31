//! Management protocol wire-format tests: explicit outer envelope, the
//! complete request/response/error set, version negotiation, and rejection
//! boundaries.

use std::collections::BTreeSet;

use nexcab_protocol::admin::{
    ADMIN_ENVELOPE, ADMIN_PROTOCOL_VERSION, AdminDecodeError, AdminErrorCode, AdminProtocolVersion,
    AdminRequest, AdminRequestBody, AdminResponse, AdminResponseBody, DaemonStatus, MappingMode,
    MappingState, NodeAddressSource, NodeAddressView, NodeConnectionState, NodeDetailView,
    NodeGrantView, NodeInviteResult, NodeOperationView, NodeRelationView, NotificationStatus,
    ServiceGroupView, ServiceVisibility, TcpMappingView, decode_request, decode_response,
    encode_request, encode_response,
};
use serde::Serialize;

const NODE_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const NODE_B: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const V10: AdminProtocolVersion = AdminProtocolVersion { major: 1, minor: 0 };
const V11: AdminProtocolVersion = AdminProtocolVersion { major: 1, minor: 1 };
const V20: AdminProtocolVersion = AdminProtocolVersion { major: 2, minor: 0 };

/// Minimal raw MessagePack cursor used to inspect wire key sets and string
/// values without going through the typed codec.
struct RawCursor<'a> {
    data: &'a [u8],
}

impl<'a> RawCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    fn take(&mut self, count: usize) -> Result<&'a [u8], &'static str> {
        if self.data.len() < count {
            return Err("unexpected end of payload");
        }
        let (head, tail) = self.data.split_at(count);
        self.data = tail;
        Ok(head)
    }

    fn byte(&mut self) -> Result<u8, &'static str> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u32, &'static str> {
        let bytes = self.take(2)?;
        Ok(u16::from_be_bytes([bytes[0], bytes[1]]) as u32)
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        let bytes = self.take(4)?;
        Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
    }

    fn skip_bytes(&mut self, count: usize) -> Result<(), &'static str> {
        self.take(count)?;
        Ok(())
    }

    fn skip_value(&mut self) -> Result<(), &'static str> {
        let marker = self.byte()?;
        match marker {
            0x00..=0x7f | 0xe0..=0xff | 0xc0 | 0xc2 | 0xc3 => Ok(()),
            0xc4 => {
                let len = self.byte()?;
                self.skip_bytes(len as usize)
            }
            0xc5 => {
                let len = self.u16()?;
                self.skip_bytes(len as usize)
            }
            0xc6 => {
                let len = self.u32()?;
                self.skip_bytes(len as usize)
            }
            0xc7 => {
                self.skip_bytes(1)?;
                let len = self.byte()?;
                self.skip_bytes(len as usize)
            }
            0xc8 => {
                self.skip_bytes(1)?;
                let len = self.u16()?;
                self.skip_bytes(len as usize)
            }
            0xc9 => {
                self.skip_bytes(1)?;
                let len = self.u32()?;
                self.skip_bytes(len as usize)
            }
            0xca => self.skip_bytes(4),
            0xcb => self.skip_bytes(8),
            0xcc => self.skip_bytes(1),
            0xcd => self.skip_bytes(2),
            0xce => self.skip_bytes(4),
            0xcf => self.skip_bytes(8),
            0xd0 => self.skip_bytes(1),
            0xd1 => self.skip_bytes(2),
            0xd2 => self.skip_bytes(4),
            0xd3 => self.skip_bytes(8),
            0xd4 => self.skip_bytes(2),
            0xd5 => self.skip_bytes(3),
            0xd6 => self.skip_bytes(5),
            0xd7 => self.skip_bytes(9),
            0xd8 => self.skip_bytes(17),
            0xd9 => {
                let len = self.byte()?;
                self.skip_bytes(len as usize)
            }
            0xda => {
                let len = self.u16()?;
                self.skip_bytes(len as usize)
            }
            0xdb => {
                let len = self.u32()?;
                self.skip_bytes(len as usize)
            }
            0xdc => {
                let count = self.u16()?;
                self.skip_sequence(count as usize, 1)
            }
            0xdd => {
                let count = self.u32()?;
                self.skip_sequence(count as usize, 1)
            }
            0xde => {
                let count = self.u16()?;
                self.skip_sequence(count as usize, 2)
            }
            0xdf => {
                let count = self.u32()?;
                self.skip_sequence(count as usize, 2)
            }
            0x80..=0x8f => {
                let count = (marker & 0x0f) as usize;
                self.skip_sequence(count, 2)
            }
            0x90..=0x9f => {
                let count = (marker & 0x0f) as usize;
                self.skip_sequence(count, 1)
            }
            0xa0..=0xbf => {
                let len = (marker & 0x1f) as usize;
                self.skip_bytes(len)
            }
            _ => Err("invalid msgpack marker"),
        }
    }

    fn skip_sequence(&mut self, count: usize, per_value: usize) -> Result<(), &'static str> {
        for _ in 0..count {
            for _ in 0..per_value {
                self.skip_value()?;
            }
        }
        Ok(())
    }

    fn map_len(&mut self) -> Result<usize, &'static str> {
        let marker = self.byte()?;
        match marker {
            0x80..=0x8f => Ok((marker & 0x0f) as usize),
            0xde => Ok(self.u16()? as usize),
            0xdf => Ok(self.u32()? as usize),
            _ => Err("expected msgpack map"),
        }
    }

    fn str_value(&mut self) -> Result<String, &'static str> {
        let marker = self.byte()?;
        let len = match marker {
            0xa0..=0xbf => (marker & 0x1f) as usize,
            0xd9 => self.byte()? as usize,
            0xda => self.u16()? as usize,
            0xdb => self.u32()? as usize,
            _ => return Err("expected msgpack str"),
        };
        let bytes = self.take(len)?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|_| "invalid utf8")
    }

    fn read_map_keys(&mut self) -> Result<Vec<String>, &'static str> {
        let count = self.map_len()?;
        let mut keys = Vec::with_capacity(count);
        for _ in 0..count {
            keys.push(self.str_value()?);
            self.skip_value()?;
        }
        Ok(keys)
    }

    fn find_key(&mut self, target: &str) -> Result<(), &'static str> {
        let count = self.map_len()?;
        for _ in 0..count {
            let key = self.str_value()?;
            if key == target {
                return Ok(());
            }
            self.skip_value()?;
        }
        Err("map key not found")
    }
}

fn keys(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
}

fn outer_keys(payload: &[u8]) -> BTreeSet<String> {
    let mut cursor = RawCursor::new(payload);
    cursor
        .read_map_keys()
        .expect("outer map")
        .into_iter()
        .collect()
}

fn outer_envelope(payload: &[u8]) -> String {
    let mut cursor = RawCursor::new(payload);
    cursor.find_key("envelope").expect("envelope key");
    cursor.str_value().expect("envelope string")
}

/// Returns the key set of the nested map reached by following `path` inside
/// the outer `message` map.
fn message_keys(payload: &[u8], path: &[&str]) -> BTreeSet<String> {
    let mut cursor = RawCursor::new(payload);
    cursor.find_key("message").expect("message key");
    for key in path {
        cursor
            .find_key(key)
            .unwrap_or_else(|error| panic!("wire key {key:?} of {path:?} missing: {error}"));
    }
    cursor
        .read_map_keys()
        .unwrap_or_else(|error| panic!("wire map at {path:?} invalid: {error}"))
        .into_iter()
        .collect()
}

fn message_str(payload: &[u8], path: &[&str]) -> String {
    let mut cursor = RawCursor::new(payload);
    cursor.find_key("message").expect("message key");
    for key in path {
        cursor
            .find_key(key)
            .unwrap_or_else(|error| panic!("wire key {key:?} of {path:?} missing: {error}"));
    }
    cursor
        .str_value()
        .unwrap_or_else(|error| panic!("wire string at {path:?} invalid: {error}"))
}

fn sample_view() -> TcpMappingView {
    TcpMappingView {
        source_node_id: NODE_B.to_owned(),
        entry_id: "webui".to_owned(),
        assigned_port: Some(50001),
        mode: MappingMode::Manual,
        state: MappingState::Active,
        last_error: None,
    }
}

fn request(body: AdminRequestBody) -> AdminRequest {
    AdminRequest {
        protocol: V10,
        body,
    }
}

fn response(body: AdminResponseBody) -> AdminResponse {
    AdminResponse {
        protocol: V10,
        body,
    }
}

fn sample_status() -> DaemonStatus {
    DaemonStatus {
        software_version: "0.1.0".to_owned(),
        node_id: NODE_A.to_owned(),
        schema_version: 1,
    }
}

fn sample_group() -> ServiceGroupView {
    ServiceGroupView {
        group_id: "web".to_owned(),
        name: "Web".to_owned(),
        visibility: ServiceVisibility::Local,
        enabled: true,
        health_check: None,
        entries: vec![],
    }
}

fn sample_node_view() -> NodeAddressView {
    NodeAddressView {
        node_id: NODE_B.to_owned(),
        source: NodeAddressSource::Default,
        addresses: vec!["127.0.0.1:5022".to_owned()],
    }
}

#[derive(Serialize)]
struct RawOuter<T> {
    envelope: &'static str,
    message: T,
}

#[derive(Serialize)]
struct RawEnvelope<T> {
    protocol: AdminProtocolVersion,
    body: T,
}

#[derive(Serialize)]
struct RawMapping {
    source_node_id: String,
    entry_id: String,
    assigned_port: u16,
    mode: String,
    state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    last_error: Option<String>,
}

#[derive(Serialize)]
struct RawShowBody {
    r#type: String,
    mapping: RawMapping,
}

#[derive(Serialize)]
struct RawErrorBody {
    r#type: String,
    code: String,
    message: String,
}

fn raw_mapping(mode: &str, state: &str) -> RawMapping {
    RawMapping {
        source_node_id: NODE_B.to_owned(),
        entry_id: "webui".to_owned(),
        assigned_port: 50001,
        mode: mode.to_owned(),
        state: state.to_owned(),
        last_error: None,
    }
}

fn raw_show_payload(mapping: RawMapping) -> Vec<u8> {
    rmp_serde::to_vec_named(&RawOuter {
        envelope: ADMIN_ENVELOPE,
        message: RawEnvelope {
            protocol: V10,
            body: RawShowBody {
                r#type: "tcp_mapping_show".to_owned(),
                mapping,
            },
        },
    })
    .expect("encode raw show body")
}

fn raw_error_payload(code: &str) -> Vec<u8> {
    rmp_serde::to_vec_named(&RawOuter {
        envelope: ADMIN_ENVELOPE,
        message: RawEnvelope {
            protocol: V10,
            body: RawErrorBody {
                r#type: "error".to_owned(),
                code: code.to_owned(),
                message: "fixed message".to_owned(),
            },
        },
    })
    .expect("encode raw error body")
}

#[test]
fn admin_protocol_is_1_1_and_negotiates_same_major() {
    assert_eq!(ADMIN_PROTOCOL_VERSION, V11);
    assert_eq!(ADMIN_PROTOCOL_VERSION.negotiate(V10), Ok(V10));
    assert_eq!(ADMIN_PROTOCOL_VERSION.negotiate(V11), Ok(V11));
    assert!(ADMIN_PROTOCOL_VERSION.negotiate(V20).is_err());
    assert!(AdminProtocolVersion::new(0, 0).negotiate(V10).is_err());
}

#[test]
fn service_catalog_is_gated_and_uses_named_request_and_response_maps() {
    use nexcab_protocol::admin::{CatalogQuery, ServiceCatalog};
    for (query, scope) in [
        (CatalogQuery::All, "all"),
        (CatalogQuery::Local, "local"),
        (
            CatalogQuery::Entry {
                peer: "nas".into(),
                entry_id: "web".into(),
            },
            "entry",
        ),
        (CatalogQuery::Node { peer: "nas".into() }, "node"),
        (
            CatalogQuery::Target {
                peer: "nas".into(),
                target: "web".into(),
                group_only: true,
            },
            "target",
        ),
    ] {
        let body = AdminRequestBody::ServiceCatalog { query };
        assert_eq!(body.minimum_minor(), 1);
        let request = AdminRequest {
            protocol: V11,
            body,
        };
        let payload = encode_request(&request).unwrap();
        assert_eq!(message_str(&payload, &["body", "type"]), "service_catalog");
        assert_eq!(message_str(&payload, &["body", "query", "scope"]), scope);
        assert_eq!(decode_request(&payload), Ok(request));
    }
    let response = AdminResponse {
        protocol: V11,
        body: AdminResponseBody::ServiceCatalog {
            catalog: ServiceCatalog {
                snapshot_version: 1,
                gateway: "127.0.0.1:6123".into(),
                local: vec![],
                remote: vec![],
            },
        },
    };
    let payload = encode_response(&response).unwrap();
    assert_eq!(message_str(&payload, &["body", "type"]), "service_catalog");
    assert_eq!(
        message_keys(&payload, &["body", "catalog"]),
        keys(&["snapshot_version", "gateway", "local", "remote"])
    );
    assert_eq!(decode_response(&payload), Ok(response));
}

#[test]
fn all_25_baseline_requests_roundtrip_with_outer_envelope_and_exact_tags() {
    let cases = [
        (AdminRequestBody::Ping, "ping", vec!["type"]),
        (AdminRequestBody::Status, "status", vec!["type"]),
        (
            AdminRequestBody::ServiceAdd {
                group_id: "web".to_owned(),
                toml: "name = \"Web\"\n".to_owned(),
            },
            "service_add",
            vec!["type", "group_id", "toml"],
        ),
        (
            AdminRequestBody::ServiceUpdate {
                group_id: "web".to_owned(),
                toml: "name = \"Web\"\n".to_owned(),
            },
            "service_update",
            vec!["type", "group_id", "toml"],
        ),
        (
            AdminRequestBody::ServiceRemove {
                group_id: "web".to_owned(),
            },
            "service_remove",
            vec!["type", "group_id"],
        ),
        (
            AdminRequestBody::ServiceEnable {
                group_id: "web".to_owned(),
            },
            "service_enable",
            vec!["type", "group_id"],
        ),
        (
            AdminRequestBody::ServiceDisable {
                group_id: "web".to_owned(),
            },
            "service_disable",
            vec!["type", "group_id"],
        ),
        (AdminRequestBody::ServiceList, "service_list", vec!["type"]),
        (
            AdminRequestBody::ServiceShow {
                group_id: "web".to_owned(),
            },
            "service_show",
            vec!["type", "group_id"],
        ),
        (AdminRequestBody::Reload, "reload", vec!["type"]),
        (
            AdminRequestBody::Invite {
                mode: "mutual".to_owned(),
                ttl_secs: 60,
            },
            "invite",
            vec!["type", "mode", "ttl_secs"],
        ),
        (
            AdminRequestBody::Link {
                address: "127.0.0.1:5022".to_owned(),
                token: "v1:token".to_owned(),
                pin: "SHA256:pin".to_owned(),
            },
            "link",
            vec!["type", "address", "token", "pin"],
        ),
        (
            AdminRequestBody::Unlink {
                peer: NODE_A.to_owned(),
                direction: None,
            },
            "unlink",
            vec!["type", "peer", "direction"],
        ),
        (AdminRequestBody::NodeList, "node_list", vec!["type"]),
        (
            AdminRequestBody::NodeShow {
                peer: NODE_A.to_owned(),
            },
            "node_show",
            vec!["type", "peer"],
        ),
        (
            AdminRequestBody::NodeAliasShow {
                peer: "abcd".to_owned(),
            },
            "node_alias_show",
            vec!["type", "peer"],
        ),
        (
            AdminRequestBody::NodeAliasSet {
                peer: "node-12345678".to_owned(),
                alias: "Edge.Lan".to_owned(),
            },
            "node_alias_set",
            vec!["type", "peer", "alias"],
        ),
        (
            AdminRequestBody::NodeAliasClear {
                peer: "edge.lan".to_owned(),
            },
            "node_alias_clear",
            vec!["type", "peer"],
        ),
        (
            AdminRequestBody::NodeAddressList {
                peer: NODE_A.to_owned(),
            },
            "node_address_list",
            vec!["type", "peer"],
        ),
        (
            AdminRequestBody::NodeAddressSet {
                peer: NODE_A.to_owned(),
                addresses: vec!["127.0.0.1:5022".to_owned()],
            },
            "node_address_set",
            vec!["type", "peer", "addresses"],
        ),
        (
            AdminRequestBody::NodeAddressClear {
                peer: NODE_A.to_owned(),
            },
            "node_address_clear",
            vec!["type", "peer"],
        ),
        (
            AdminRequestBody::TcpMappingList,
            "tcp_mapping_list",
            vec!["type"],
        ),
        (
            AdminRequestBody::TcpMappingShow {
                source_node_ref: NODE_A.to_owned(),
                entry_id: "webui".to_owned(),
            },
            "tcp_mapping_show",
            vec!["type", "source_node_ref", "entry_id"],
        ),
        (
            AdminRequestBody::TcpMappingSetPort {
                source_node_ref: NODE_A.to_owned(),
                entry_id: "webui".to_owned(),
                port: 50001,
            },
            "tcp_mapping_set_port",
            vec!["type", "source_node_ref", "entry_id", "port"],
        ),
        (
            AdminRequestBody::TcpMappingSetAuto {
                source_node_ref: NODE_A.to_owned(),
                entry_id: "webui".to_owned(),
            },
            "tcp_mapping_set_auto",
            vec!["type", "source_node_ref", "entry_id"],
        ),
    ];
    assert_eq!(cases.len(), 25);
    for (body, tag, body_keys) in cases {
        assert_eq!(body.minimum_minor(), 0);
        let req = request(body);
        let payload = encode_request(&req).expect("encode request");
        assert_eq!(
            outer_keys(&payload),
            keys(&["envelope", "message"]),
            "outer keys of {tag}"
        );
        assert_eq!(outer_envelope(&payload), ADMIN_ENVELOPE);
        assert_eq!(
            message_keys(&payload, &[]),
            keys(&["protocol", "body"]),
            "inner message keys of {tag}"
        );
        assert_eq!(
            message_keys(&payload, &["protocol"]),
            keys(&["major", "minor"]),
            "protocol keys of {tag}"
        );
        assert_eq!(
            message_keys(&payload, &["body"]),
            keys(&body_keys),
            "body key set of {tag}"
        );
        assert_eq!(message_str(&payload, &["body", "type"]), tag);
        assert_eq!(decode_request(&payload), Ok(req));
    }
}

#[test]
fn all_18_baseline_typed_responses_and_error_roundtrip() {
    let responses: Vec<(AdminResponseBody, &str)> = vec![
        (AdminResponseBody::Pong, "pong"),
        (
            AdminResponseBody::Status {
                status: sample_status(),
            },
            "status",
        ),
        (
            AdminResponseBody::ServiceChanged {
                snapshot_version: 2,
                notification: NotificationStatus::Enqueued,
            },
            "service_changed",
        ),
        (
            AdminResponseBody::ServiceList {
                snapshot_version: 2,
                groups: vec![sample_group()],
            },
            "service_list",
        ),
        (
            AdminResponseBody::ServiceShow {
                snapshot_version: 2,
                group: sample_group(),
            },
            "service_show",
        ),
        (
            AdminResponseBody::Invite {
                invite: NodeInviteResult {
                    token: "v1:token".to_owned(),
                    mode: "mutual".to_owned(),
                    expires_at: 1,
                    issuer: NODE_A.to_owned(),
                },
            },
            "invite",
        ),
        (
            AdminResponseBody::Linked {
                operation: NodeOperationView {
                    operation_id: "op".to_owned(),
                    mode: "mutual".to_owned(),
                    state: "committed".to_owned(),
                    grants: vec![NodeGrantView {
                        caller: NODE_A.to_owned(),
                        owner: NODE_B.to_owned(),
                        grant_id: "1".repeat(64),
                        state: "committed".to_owned(),
                    }],
                },
            },
            "linked",
        ),
        (
            AdminResponseBody::Unlinked {
                revoked: vec![NodeRelationView {
                    peer: NODE_B.to_owned(),
                    direction: "outbound".to_owned(),
                    state: "revoked".to_owned(),
                    epoch: 1,
                    grant_id: "1".repeat(64),
                    operation_id: "op".to_owned(),
                }],
            },
            "unlinked",
        ),
        (
            AdminResponseBody::NodeList {
                nodes: vec![nexcab_protocol::admin::NodeSummaryView {
                    node_id: NODE_B.to_owned(),
                    name: "node-b".to_owned(),
                    alias: Some("Edge.Lan".to_owned()),
                    state: NodeConnectionState::Online,
                    offline_reason: None,
                }],
            },
            "node_list",
        ),
        (
            AdminResponseBody::NodeShow {
                node: NodeDetailView {
                    node_id: NODE_B.to_owned(),
                    name: "node-bbbbbbbb".to_owned(),
                    alias: None,
                    state: NodeConnectionState::Offline,
                    offline_reason: Some(nexcab_protocol::admin::NodeOfflineReason::SessionClosed),
                },
            },
            "node_show",
        ),
        (
            AdminResponseBody::NodeAlias {
                node_id: NODE_B.to_owned(),
                alias: Some("Edge.Lan".to_owned()),
            },
            "node_alias",
        ),
        (
            AdminResponseBody::NodeAddressList {
                node: sample_node_view(),
            },
            "node_address_list",
        ),
        (
            AdminResponseBody::NodeAddressSet {
                node: NodeAddressView {
                    source: NodeAddressSource::Override,
                    ..sample_node_view()
                },
            },
            "node_address_set",
        ),
        (
            AdminResponseBody::NodeAddressClear {
                node: sample_node_view(),
            },
            "node_address_clear",
        ),
        (
            AdminResponseBody::TcpMappingList {
                mappings: vec![sample_view()],
            },
            "tcp_mapping_list",
        ),
        (
            AdminResponseBody::TcpMappingShow {
                mapping: sample_view(),
            },
            "tcp_mapping_show",
        ),
        (
            AdminResponseBody::TcpMappingSetPort {
                mapping: TcpMappingView {
                    assigned_port: Some(50002),
                    ..sample_view()
                },
            },
            "tcp_mapping_set_port",
        ),
        (
            AdminResponseBody::TcpMappingSetAuto {
                mapping: TcpMappingView {
                    assigned_port: None,
                    mode: MappingMode::Auto,
                    state: MappingState::Unallocated,
                    ..sample_view()
                },
            },
            "tcp_mapping_set_auto",
        ),
    ];
    assert_eq!(responses.len(), 18);
    for (body, tag) in responses {
        let resp = response(body);
        let payload = encode_response(&resp).expect("encode response");
        assert_eq!(
            outer_keys(&payload),
            keys(&["envelope", "message"]),
            "outer keys of {tag}"
        );
        assert_eq!(outer_envelope(&payload), ADMIN_ENVELOPE);
        assert_eq!(
            message_keys(&payload, &[]),
            keys(&["protocol", "body"]),
            "inner message keys of {tag}"
        );
        assert_eq!(message_str(&payload, &["body", "type"]), tag);
        assert_eq!(decode_response(&payload), Ok(resp));
    }

    let err = AdminResponse::error(V10, AdminErrorCode::UnsupportedRequest, "fixed message");
    let payload = encode_response(&err).expect("encode error");
    assert_eq!(outer_envelope(&payload), ADMIN_ENVELOPE);
    assert_eq!(message_str(&payload, &["body", "type"]), "error");
    assert_eq!(
        message_keys(&payload, &["body"]),
        keys(&["type", "code", "message"])
    );
    assert_eq!(decode_response(&payload), Ok(err));
}

#[test]
fn all_27_error_codes_display_and_roundtrip() {
    let codes = [
        ("incompatible_version", AdminErrorCode::IncompatibleVersion),
        ("unsupported_request", AdminErrorCode::UnsupportedRequest),
        ("internal", AdminErrorCode::Internal),
        ("invalid_service", AdminErrorCode::InvalidService),
        ("service_exists", AdminErrorCode::ServiceExists),
        ("service_not_found", AdminErrorCode::ServiceNotFound),
        ("service_conflict", AdminErrorCode::ServiceConflict),
        ("commit_failed", AdminErrorCode::CommitFailed),
        ("reload_required", AdminErrorCode::ReloadRequired),
        ("publication_failed", AdminErrorCode::PublicationFailed),
        ("response_too_large", AdminErrorCode::ResponseTooLarge),
        ("invalid_node_request", AdminErrorCode::InvalidNodeRequest),
        ("node_conflict", AdminErrorCode::NodeConflict),
        ("node_expired", AdminErrorCode::NodeExpired),
        ("node_token_invalid", AdminErrorCode::NodeTokenInvalid),
        (
            "node_identity_mismatch",
            AdminErrorCode::NodeIdentityMismatch,
        ),
        ("node_not_found", AdminErrorCode::NodeNotFound),
        (
            "ambiguous_node_reference",
            AdminErrorCode::AmbiguousNodeReference,
        ),
        ("alias_conflict", AdminErrorCode::AliasConflict),
        ("alias_not_found", AdminErrorCode::AliasNotFound),
        ("node_network", AdminErrorCode::NodeNetwork),
        ("invalid_tcp_request", AdminErrorCode::InvalidTcpRequest),
        ("tcp_target_not_found", AdminErrorCode::TcpTargetNotFound),
        (
            "tcp_target_not_tcp_port",
            AdminErrorCode::TcpTargetNotTcpPort,
        ),
        ("tcp_port_conflict", AdminErrorCode::TcpPortConflict),
        ("tcp_port_unavailable", AdminErrorCode::TcpPortUnavailable),
        ("tcp_pool_exhausted", AdminErrorCode::TcpPoolExhausted),
    ];
    assert_eq!(codes.len(), 27);
    for (wire_name, code) in codes {
        assert_eq!(code.to_string(), wire_name);
        let response = AdminResponse::error(V10, code, "fixed message");
        let payload = encode_response(&response).expect("encode error response");
        assert_eq!(decode_response(&payload), Ok(response));
        assert_eq!(message_str(&payload, &["body", "code"]), wire_name);
    }
}

#[test]
fn tcp_mapping_input_requires_a_reference_and_never_falls_back_to_the_output_field() {
    #[derive(Serialize)]
    struct MappingInput<'a> {
        r#type: &'a str,
        source_node_id: &'a str,
        entry_id: &'a str,
        port: u32,
    }

    for tag in [
        "tcp_mapping_show",
        "tcp_mapping_set_port",
        "tcp_mapping_set_auto",
    ] {
        let payload = rmp_serde::to_vec_named(&RawOuter {
            envelope: ADMIN_ENVELOPE,
            message: RawEnvelope {
                protocol: V10,
                body: MappingInput {
                    r#type: tag,
                    source_node_id: NODE_A,
                    entry_id: "demo",
                    port: 50001,
                },
            },
        })
        .expect("encode request with missing source_node_ref");
        assert_eq!(
            decode_request(&payload),
            Err(AdminDecodeError::InvalidMessage),
            "{tag}"
        );
    }
}

#[test]
fn alias_reply_only_contains_the_resolved_id_and_optional_local_spelling() {
    for alias in [None, Some("Edge.Lan".to_owned())] {
        let mut expected = vec!["type", "node_id"];
        if alias.is_some() {
            expected.push("alias");
        }
        let payload = encode_response(&AdminResponse {
            protocol: V10,
            body: AdminResponseBody::NodeAlias {
                node_id: NODE_B.to_owned(),
                alias,
            },
        })
        .unwrap();
        assert_eq!(message_keys(&payload, &["body"]), keys(&expected));
    }
}

#[test]
fn port_is_wire_u32_without_protocol_layer_range_check() {
    for port in [0u32, 1, 65535, 70000] {
        let req = request(AdminRequestBody::TcpMappingSetPort {
            source_node_ref: NODE_A.to_owned(),
            entry_id: "webui".to_owned(),
            port,
        });
        let payload = encode_request(&req).expect("encode set port");
        assert_eq!(decode_request(&payload), Ok(req));
        assert_eq!(
            message_str(&payload, &["body", "type"]),
            "tcp_mapping_set_port"
        );
    }
}

#[test]
fn tcp_mapping_view_wire_field_set_and_enum_strings() {
    let full = encode_response(&response(AdminResponseBody::TcpMappingShow {
        mapping: TcpMappingView {
            source_node_id: NODE_B.to_owned(),
            entry_id: "webui".to_owned(),
            assigned_port: Some(50001),
            mode: MappingMode::Manual,
            state: MappingState::Active,
            last_error: Some("bind_failed".to_owned()),
        },
    }))
    .expect("encode full view");
    assert_eq!(
        message_keys(&full, &["body", "mapping"]),
        keys(&[
            "source_node_id",
            "entry_id",
            "assigned_port",
            "mode",
            "state",
            "last_error"
        ])
    );
    assert_eq!(message_str(&full, &["body", "mapping", "mode"]), "manual");
    assert_eq!(message_str(&full, &["body", "mapping", "state"]), "active");

    let minimal = encode_response(&response(AdminResponseBody::TcpMappingShow {
        mapping: TcpMappingView {
            source_node_id: NODE_B.to_owned(),
            entry_id: "webui".to_owned(),
            assigned_port: None,
            mode: MappingMode::Auto,
            state: MappingState::Unallocated,
            last_error: None,
        },
    }))
    .expect("encode minimal view");
    assert_eq!(
        message_keys(&minimal, &["body", "mapping"]),
        keys(&["source_node_id", "entry_id", "mode", "state"])
    );
    assert_eq!(message_str(&minimal, &["body", "mapping", "mode"]), "auto");
    assert_eq!(
        message_str(&minimal, &["body", "mapping", "state"]),
        "unallocated"
    );
}

#[test]
fn outer_envelope_and_legacy_flat_payloads_are_rejected() {
    let req = request(AdminRequestBody::Ping);
    let flat_request = rmp_serde::to_vec_named(&req).expect("encode flat request");
    assert_eq!(
        decode_request(&flat_request),
        Err(AdminDecodeError::UnsupportedEnvelope)
    );
    let resp = response(AdminResponseBody::Pong);
    let flat_response = rmp_serde::to_vec_named(&resp).expect("encode flat response");
    assert_eq!(
        decode_response(&flat_response),
        Err(AdminDecodeError::UnsupportedEnvelope)
    );

    #[derive(Serialize)]
    struct MsgOnly<T> {
        message: T,
    }
    #[derive(Serialize)]
    struct WrongEnv<T> {
        envelope: &'static str,
        message: T,
    }
    #[derive(Serialize)]
    struct Extra<T> {
        envelope: &'static str,
        message: T,
        extra: u32,
    }
    let missing = rmp_serde::to_vec_named(&MsgOnly {
        message: req.clone(),
    })
    .expect("missing");
    let wrong = rmp_serde::to_vec_named(&WrongEnv {
        envelope: "nexcab.admin.v2",
        message: req.clone(),
    })
    .expect("wrong");
    let extra = rmp_serde::to_vec_named(&Extra {
        envelope: ADMIN_ENVELOPE,
        message: req.clone(),
        extra: 1,
    })
    .expect("extra");
    let array = rmp_serde::to_vec(&(ADMIN_ENVELOPE, req.clone())).expect("array");
    for payload in [missing, wrong, extra, array] {
        assert_eq!(
            decode_request(&payload),
            Err(AdminDecodeError::UnsupportedEnvelope)
        );
    }

    // Duplicate outer key: two message keys in the outer map.
    let duplicate_hex = "83a8656e76656c6f7065af6e65786361622e61646d696e2e7631a76d65737361676582a870726f746f636f6c82a56d616a6f7201a56d696e6f7200a4626f647981a474797065a470696e67a76d65737361676582a870726f746f636f6c82a56d616a6f7201a56d696e6f7200a4626f647981a474797065a470696e67";
    let duplicate: Vec<u8> = duplicate_hex
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ascii");
            u8::from_str_radix(pair, 16).expect("hex")
        })
        .collect();
    assert_eq!(
        decode_request(&duplicate),
        Err(AdminDecodeError::UnsupportedEnvelope)
    );
    let legacy_hex =
        "82a870726f746f636f6c82a56d616a6f7201a56d696e6f7200a4626f647981a474797065a470696e67";
    let legacy: Vec<u8> = legacy_hex
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ascii");
            u8::from_str_radix(pair, 16).expect("hex")
        })
        .collect();
    assert_eq!(
        decode_request(&legacy),
        Err(AdminDecodeError::UnsupportedEnvelope)
    );

    let payload = encode_request(&req).expect("encode");
    // Positive sanity check: same request with valid outer envelope decodes.
    assert_eq!(decode_request(&payload), Ok(req));
}

#[test]
fn invalid_inner_payloads_are_rejected_as_invalid_message() {
    let unknown_code = raw_error_payload("tcp_mapping_bogus");
    assert_eq!(
        decode_response(&unknown_code),
        Err(AdminDecodeError::InvalidMessage)
    );
    let known_code = raw_error_payload("tcp_port_conflict");
    assert!(matches!(
        decode_response(&known_code)
            .expect("decode known error")
            .body,
        AdminResponseBody::Error {
            code: AdminErrorCode::TcpPortConflict,
            ..
        }
    ));

    for payload in [
        raw_show_payload(raw_mapping("turbo", "active")),
        raw_show_payload(raw_mapping("auto", "weird")),
        raw_show_payload(raw_mapping("MANUAL", "ACTIVE")),
    ] {
        assert_eq!(
            decode_response(&payload),
            Err(AdminDecodeError::InvalidMessage)
        );
    }
    let valid = raw_show_payload(raw_mapping("manual", "conflict"));
    assert_eq!(
        decode_response(&valid),
        Ok(response(AdminResponseBody::TcpMappingShow {
            mapping: TcpMappingView {
                source_node_id: NODE_B.to_owned(),
                entry_id: "webui".to_owned(),
                assigned_port: Some(50001),
                mode: MappingMode::Manual,
                state: MappingState::Conflict,
                last_error: None,
            },
        }))
    );

    #[derive(Serialize)]
    #[serde(tag = "type", rename_all = "snake_case")]
    enum FutureRequestBody {
        FutureCommand,
    }
    let unknown_request = rmp_serde::to_vec_named(&RawOuter {
        envelope: ADMIN_ENVELOPE,
        message: RawEnvelope {
            protocol: V10,
            body: FutureRequestBody::FutureCommand,
        },
    })
    .expect("encode unknown request");
    assert_eq!(
        decode_request(&unknown_request),
        Err(AdminDecodeError::InvalidMessage)
    );
}

#[test]
fn unknown_fields_in_known_inner_messages_are_ignored() {
    #[derive(Serialize)]
    struct FutureMapping {
        source_node_id: String,
        entry_id: String,
        assigned_port: u16,
        mode: String,
        state: String,
        last_error: Option<String>,
        future_field: u32,
    }
    #[derive(Serialize)]
    struct FutureBody {
        r#type: String,
        mapping: FutureMapping,
    }
    let payload = rmp_serde::to_vec_named(&RawOuter {
        envelope: ADMIN_ENVELOPE,
        message: RawEnvelope {
            protocol: V10,
            body: FutureBody {
                r#type: "tcp_mapping_show".to_owned(),
                mapping: FutureMapping {
                    source_node_id: NODE_B.to_owned(),
                    entry_id: "webui".to_owned(),
                    assigned_port: 50001,
                    mode: "manual".to_owned(),
                    state: "active".to_owned(),
                    last_error: None,
                    future_field: 7,
                },
            },
        },
    })
    .expect("encode future view");
    assert_eq!(
        decode_response(&payload),
        Ok(response(AdminResponseBody::TcpMappingShow {
            mapping: TcpMappingView {
                source_node_id: NODE_B.to_owned(),
                entry_id: "webui".to_owned(),
                assigned_port: Some(50001),
                mode: MappingMode::Manual,
                state: MappingState::Active,
                last_error: None,
            },
        }))
    );
}
