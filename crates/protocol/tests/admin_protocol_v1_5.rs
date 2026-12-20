//! Management protocol 1.5 wire-format regression tests.
//!
//! These tests pin the 1.5 additions (TCP mapping management requests,
//! responses, view and error codes) and the guarantee that the 1.0-1.4
//! envelopes, request/response shapes and rejection rules are unchanged.

use std::collections::BTreeSet;

use nexcab_protocol::admin::{
    ADMIN_PROTOCOL_VERSION, AdminDecodeError, AdminErrorCode, AdminProtocolVersion, AdminRequest,
    AdminRequestBody, AdminResponse, AdminResponseBody, DaemonStatus, MappingMode, MappingState,
    NodeAddressSource, NodeAddressView, ServiceGroupView, ServiceVisibility, TcpMappingView,
    decode_request, decode_response, encode_request, encode_response,
};
use serde::Serialize;

const NODE_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const NODE_B: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";
const V14: AdminProtocolVersion = AdminProtocolVersion { major: 1, minor: 4 };
const V15: AdminProtocolVersion = AdminProtocolVersion { major: 1, minor: 5 };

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

    /// Skips one complete MessagePack value at the cursor position.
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

    /// Skips `count` values, each occupying `per_value` cursor steps.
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

    /// Reads the map at the cursor and returns its string keys in wire order.
    fn read_map_keys(&mut self) -> Result<Vec<String>, &'static str> {
        let count = self.map_len()?;
        let mut keys = Vec::with_capacity(count);
        for _ in 0..count {
            keys.push(self.str_value()?);
            self.skip_value()?;
        }
        Ok(keys)
    }

    /// Descends into the value stored under `key` in the map at the cursor.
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

/// Returns the key set of the nested map reached by following `path`.
///
/// Panics when the path or map shape does not exist; the walker only ever
/// inspects payloads produced by this crate's own encoders.
fn wire_keys(payload: &[u8], path: &[&str]) -> BTreeSet<String> {
    let mut cursor = RawCursor::new(payload);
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

/// Returns the string value stored under `path`.
///
/// Panics when the path or value shape does not exist.
fn wire_str(payload: &[u8], path: &[&str]) -> String {
    let mut cursor = RawCursor::new(payload);
    for key in path {
        cursor
            .find_key(key)
            .unwrap_or_else(|error| panic!("wire key {key:?} of {path:?} missing: {error}"));
    }
    cursor
        .str_value()
        .unwrap_or_else(|error| panic!("wire string at {path:?} invalid: {error}"))
}

fn keys(items: &[&str]) -> BTreeSet<String> {
    items.iter().map(|item| (*item).to_owned()).collect()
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

fn v15_request(body: AdminRequestBody) -> AdminRequest {
    AdminRequest {
        protocol: V15,
        body,
    }
}

fn v15_response(body: AdminResponseBody) -> AdminResponse {
    AdminResponse {
        protocol: V15,
        body,
    }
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
    rmp_serde::to_vec_named(&RawEnvelope {
        protocol: V15,
        body: RawShowBody {
            r#type: "tcp_mapping_show".to_owned(),
            mapping,
        },
    })
    .expect("encode raw show body")
}

fn raw_error_payload(code: &str) -> Vec<u8> {
    rmp_serde::to_vec_named(&RawEnvelope {
        protocol: V15,
        body: RawErrorBody {
            r#type: "error".to_owned(),
            code: code.to_owned(),
            message: "fixed message".to_owned(),
        },
    })
    .expect("encode raw error body")
}

#[test]
fn admin_version_is_1_5() {
    assert_eq!(ADMIN_PROTOCOL_VERSION, V15);
    // A 1.4 peer negotiates down to 1.4 and never sees 1.5 features.
    assert_eq!(ADMIN_PROTOCOL_VERSION.negotiate(V14), Ok(V14));
    assert_eq!(ADMIN_PROTOCOL_VERSION.negotiate(V15), Ok(V15));
}

#[test]
fn min_minor_matrix_is_pinned() {
    assert_eq!(AdminRequestBody::Ping.min_minor(), 0);
    assert_eq!(AdminRequestBody::Status.min_minor(), 0);
    assert_eq!(AdminRequestBody::ServiceList.min_minor(), 1);
    assert_eq!(
        AdminRequestBody::ServiceShow {
            group_id: "web".into()
        }
        .min_minor(),
        1
    );
    assert_eq!(AdminRequestBody::Reload.min_minor(), 1);
    assert_eq!(
        AdminRequestBody::Invite {
            mode: "mutual".into(),
            ttl_secs: 60
        }
        .min_minor(),
        2
    );
    assert_eq!(
        AdminRequestBody::Link {
            address: "127.0.0.1:5022".into(),
            token: "token".into(),
            pin: "SHA256:pin".into()
        }
        .min_minor(),
        2
    );
    assert_eq!(
        AdminRequestBody::Unlink {
            peer: NODE_A.into(),
            direction: None
        }
        .min_minor(),
        2
    );
    assert_eq!(AdminRequestBody::NodeList.min_minor(), 3);
    assert_eq!(
        AdminRequestBody::NodeShow {
            peer: NODE_A.into()
        }
        .min_minor(),
        3
    );
    assert_eq!(
        AdminRequestBody::NodeAddressList {
            peer: NODE_A.into()
        }
        .min_minor(),
        4
    );
    assert_eq!(
        AdminRequestBody::NodeAddressSet {
            peer: NODE_A.into(),
            addresses: vec!["127.0.0.1:5022".into()]
        }
        .min_minor(),
        4
    );
    assert_eq!(
        AdminRequestBody::NodeAddressClear {
            peer: NODE_A.into()
        }
        .min_minor(),
        4
    );
    assert_eq!(AdminRequestBody::TcpMappingList.min_minor(), 5);
    assert_eq!(
        AdminRequestBody::TcpMappingShow {
            source_node_id: NODE_A.into(),
            entry_id: "webui".into()
        }
        .min_minor(),
        5
    );
    assert_eq!(
        AdminRequestBody::TcpMappingSetPort {
            source_node_id: NODE_A.into(),
            entry_id: "webui".into(),
            port: 50001
        }
        .min_minor(),
        5
    );
    assert_eq!(
        AdminRequestBody::TcpMappingSetAuto {
            source_node_id: NODE_A.into(),
            entry_id: "webui".into()
        }
        .min_minor(),
        5
    );
}

#[test]
fn new_requests_roundtrip_with_exact_wire_tags() {
    let requests = [
        (
            AdminRequestBody::TcpMappingList,
            vec!["type"],
            "tcp_mapping_list",
        ),
        (
            AdminRequestBody::TcpMappingShow {
                source_node_id: NODE_A.to_owned(),
                entry_id: "webui".to_owned(),
            },
            vec!["type", "source_node_id", "entry_id"],
            "tcp_mapping_show",
        ),
        (
            AdminRequestBody::TcpMappingSetPort {
                source_node_id: NODE_A.to_owned(),
                entry_id: "webui".to_owned(),
                port: 50001,
            },
            vec!["type", "source_node_id", "entry_id", "port"],
            "tcp_mapping_set_port",
        ),
        (
            AdminRequestBody::TcpMappingSetAuto {
                source_node_id: NODE_A.to_owned(),
                entry_id: "webui".to_owned(),
            },
            vec!["type", "source_node_id", "entry_id"],
            "tcp_mapping_set_auto",
        ),
    ];
    for (body, body_keys, tag) in requests {
        let request = v15_request(body);
        let payload = encode_request(&request).expect("encode request");
        assert_eq!(decode_request(&payload), Ok(request.clone()));
        assert_eq!(
            wire_keys(&payload, &["body"]),
            keys(&body_keys),
            "body key set of {tag}"
        );
        assert_eq!(
            wire_str(&payload, &["body", "type"]),
            tag,
            "wire tag of {tag}"
        );
    }
}

#[test]
fn port_is_wire_u32_without_protocol_layer_range_check() {
    // Range validation (1..=65535) belongs to the daemon dispatch layer; the
    // wire type must stay u32 so out-of-range values are decodable and can be
    // classified with a dedicated error code instead of a decode failure.
    for port in [0u32, 1, 65535, 70000] {
        let request = v15_request(AdminRequestBody::TcpMappingSetPort {
            source_node_id: NODE_A.to_owned(),
            entry_id: "webui".to_owned(),
            port,
        });
        let payload = encode_request(&request).expect("encode set port");
        let decoded = decode_request(&payload).expect("decode set port");
        assert_eq!(decoded, request);
        assert_eq!(
            wire_str(&payload, &["body", "type"]),
            "tcp_mapping_set_port"
        );
    }
}

#[test]
fn new_responses_roundtrip_with_exact_wire_tags() {
    let list_full = v15_response(AdminResponseBody::TcpMappingList {
        mappings: vec![sample_view()],
    });
    let list_empty = v15_response(AdminResponseBody::TcpMappingList { mappings: vec![] });
    let show = v15_response(AdminResponseBody::TcpMappingShow {
        mapping: sample_view(),
    });
    let set_port = v15_response(AdminResponseBody::TcpMappingSetPort {
        mapping: TcpMappingView {
            assigned_port: Some(50002),
            ..sample_view()
        },
    });
    let set_auto = v15_response(AdminResponseBody::TcpMappingSetAuto {
        mapping: TcpMappingView {
            assigned_port: None,
            mode: MappingMode::Auto,
            state: MappingState::Unallocated,
            ..sample_view()
        },
    });
    let responses = [
        (list_full, vec!["type", "mappings"], "tcp_mapping_list"),
        (list_empty, vec!["type", "mappings"], "tcp_mapping_list"),
        (show, vec!["type", "mapping"], "tcp_mapping_show"),
        (set_port, vec!["type", "mapping"], "tcp_mapping_set_port"),
        (set_auto, vec!["type", "mapping"], "tcp_mapping_set_auto"),
    ];
    for (response, body_keys, tag) in responses {
        let payload = encode_response(&response).expect("encode response");
        assert_eq!(decode_response(&payload), Ok(response.clone()));
        assert_eq!(
            wire_keys(&payload, &["body"]),
            keys(&body_keys),
            "body key set of {tag}"
        );
        assert_eq!(
            wire_str(&payload, &["body", "type"]),
            tag,
            "wire tag of {tag}"
        );
    }
}

#[test]
fn tcp_mapping_view_wire_field_set_and_enum_strings() {
    let full = encode_response(&v15_response(AdminResponseBody::TcpMappingShow {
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
        wire_keys(&full, &["body", "mapping"]),
        keys(&[
            "source_node_id",
            "entry_id",
            "assigned_port",
            "mode",
            "state",
            "last_error"
        ]),
        "full view key set"
    );
    assert_eq!(wire_str(&full, &["body", "mapping", "mode"]), "manual");
    assert_eq!(wire_str(&full, &["body", "mapping", "state"]), "active");

    // Absent optional fields are omitted from the wire map, not written as nil.
    let minimal = encode_response(&v15_response(AdminResponseBody::TcpMappingShow {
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
        wire_keys(&minimal, &["body", "mapping"]),
        keys(&["source_node_id", "entry_id", "mode", "state"]),
        "minimal view omits assigned_port and last_error"
    );
    assert_eq!(wire_str(&minimal, &["body", "mapping", "mode"]), "auto");
    assert_eq!(
        wire_str(&minimal, &["body", "mapping", "state"]),
        "unallocated"
    );

    let conflict = encode_response(&v15_response(AdminResponseBody::TcpMappingShow {
        mapping: TcpMappingView {
            source_node_id: NODE_B.to_owned(),
            entry_id: "webui".to_owned(),
            assigned_port: Some(50003),
            mode: MappingMode::Auto,
            state: MappingState::Conflict,
            last_error: Some("port_conflict".to_owned()),
        },
    }))
    .expect("encode conflict view");
    assert_eq!(
        wire_str(&conflict, &["body", "mapping", "state"]),
        "conflict"
    );

    // Round-trip of every enum value keeps the typed view intact.
    for mode in [MappingMode::Auto, MappingMode::Manual] {
        for state in [
            MappingState::Active,
            MappingState::Unallocated,
            MappingState::Conflict,
        ] {
            let view = TcpMappingView {
                source_node_id: NODE_A.to_owned(),
                entry_id: "webui".to_owned(),
                assigned_port: Some(50000),
                mode,
                state,
                last_error: Some("pool_exhausted".to_owned()),
            };
            let payload = encode_response(&v15_response(AdminResponseBody::TcpMappingShow {
                mapping: view.clone(),
            }))
            .expect("encode enum view");
            assert_eq!(
                decode_response(&payload),
                Ok(v15_response(AdminResponseBody::TcpMappingShow {
                    mapping: view
                }))
            );
        }
    }
}

#[test]
fn new_error_codes_roundtrip_and_display_matches_wire() {
    let cases = [
        (AdminErrorCode::InvalidTcpRequest, "invalid_tcp_request"),
        (AdminErrorCode::TcpTargetNotFound, "tcp_target_not_found"),
        (
            AdminErrorCode::TcpTargetNotTcpPort,
            "tcp_target_not_tcp_port",
        ),
        (AdminErrorCode::TcpPortConflict, "tcp_port_conflict"),
        (AdminErrorCode::TcpPortUnavailable, "tcp_port_unavailable"),
        (AdminErrorCode::TcpPoolExhausted, "tcp_pool_exhausted"),
    ];
    for (code, wire_name) in cases {
        assert_eq!(code.to_string(), wire_name);
        let response = AdminResponse::error(V15, code, "fixed message");
        let payload = encode_response(&response).expect("encode error response");
        assert_eq!(decode_response(&payload), Ok(response.clone()));
        assert_eq!(
            wire_keys(&payload, &["body"]),
            keys(&["type", "code", "message"]),
            "error body key set"
        );
        assert_eq!(
            wire_str(&payload, &["body", "code"]),
            wire_name,
            "wire name of {code}"
        );
    }
}

#[test]
fn v1_4_envelope_carries_new_request_bodies() {
    // The envelope itself is version-agnostic; minor gating happens in the
    // daemon dispatch layer, so a 1.4-stamped request still encodes and
    // decodes on the wire.
    let request = AdminRequest {
        protocol: V14,
        body: AdminRequestBody::TcpMappingSetPort {
            source_node_id: NODE_A.to_owned(),
            entry_id: "webui".to_owned(),
            port: 50001,
        },
    };
    let payload = encode_request(&request).expect("encode v1.4 stamped request");
    assert_eq!(decode_request(&payload), Ok(request));
    assert_eq!(
        wire_keys(&payload, &["body"]),
        keys(&["type", "source_node_id", "entry_id", "port"])
    );
}

#[test]
fn v1_4_responses_decode_unchanged() {
    let status = DaemonStatus {
        software_version: "0.1.0".to_owned(),
        node_id: NODE_A.to_owned(),
        schema_version: 5,
    };
    let group = ServiceGroupView {
        group_id: "web".to_owned(),
        name: "Web".to_owned(),
        visibility: ServiceVisibility::Local,
        enabled: true,
        health_check: None,
        entries: vec![],
    };
    let responses = [
        AdminResponse {
            protocol: V14,
            body: AdminResponseBody::Pong,
        },
        AdminResponse {
            protocol: V14,
            body: AdminResponseBody::Status { status },
        },
        AdminResponse {
            protocol: V14,
            body: AdminResponseBody::ServiceList {
                snapshot_version: 2,
                groups: vec![group.clone()],
            },
        },
        AdminResponse {
            protocol: V14,
            body: AdminResponseBody::ServiceShow {
                snapshot_version: 2,
                group: group.clone(),
            },
        },
        AdminResponse {
            protocol: V14,
            body: AdminResponseBody::NodeAddressList {
                node: NodeAddressView {
                    node_id: NODE_B.to_owned(),
                    source: NodeAddressSource::Default,
                    addresses: vec!["127.0.0.1:5022".to_owned()],
                },
            },
        },
        AdminResponse::error(
            V14,
            AdminErrorCode::UnsupportedRequest,
            "unknown request type",
        ),
        AdminResponse::error(V14, AdminErrorCode::Internal, "internal failure"),
        AdminResponse::error(V14, AdminErrorCode::ResponseTooLarge, "oversized response"),
    ];
    for response in responses {
        let payload = encode_response(&response).expect("encode v1.4 response");
        assert_eq!(decode_response(&payload), Ok(response.clone()));
    }

    // Legacy body key sets are pinned so 1.0-1.4 shapes cannot drift.
    let list = encode_response(&AdminResponse {
        protocol: V14,
        body: AdminResponseBody::ServiceList {
            snapshot_version: 2,
            groups: vec![],
        },
    })
    .expect("encode service list");
    assert_eq!(
        wire_keys(&list, &["body"]),
        keys(&["type", "snapshot_version", "groups"])
    );
    let show = encode_response(&AdminResponse {
        protocol: V14,
        body: AdminResponseBody::ServiceShow {
            snapshot_version: 2,
            group,
        },
    })
    .expect("encode service show");
    assert_eq!(
        wire_keys(&show, &["body"]),
        keys(&["type", "snapshot_version", "group"])
    );
    let error = encode_response(&AdminResponse::error(
        V14,
        AdminErrorCode::NodeNotFound,
        "no active relation for peer",
    ))
    .expect("encode error");
    assert_eq!(
        wire_keys(&error, &["body"]),
        keys(&["type", "code", "message"])
    );
}

#[test]
fn legacy_requests_roundtrip_unchanged() {
    let requests = [
        AdminRequestBody::Ping,
        AdminRequestBody::Status,
        AdminRequestBody::ServiceList,
        AdminRequestBody::ServiceShow {
            group_id: "web".to_owned(),
        },
        AdminRequestBody::NodeAddressSet {
            peer: NODE_B.to_owned(),
            addresses: vec!["127.0.0.1:5022".to_owned()],
        },
    ];
    for body in requests {
        let request = AdminRequest {
            protocol: V14,
            body,
        };
        let payload = encode_request(&request).expect("encode legacy request");
        assert_eq!(decode_request(&payload), Ok(request.clone()));
        assert_eq!(
            wire_keys(&payload, &["protocol"]),
            keys(&["major", "minor"]),
            "protocol envelope"
        );
    }
}

#[test]
fn unknown_error_code_is_rejected() {
    let payload = raw_error_payload("tcp_mapping_bogus");
    assert_eq!(
        decode_response(&payload),
        Err(AdminDecodeError::InvalidMessage)
    );
    // A known code in the same shape still decodes.
    let payload = raw_error_payload("tcp_port_conflict");
    let decoded = decode_response(&payload).expect("decode known error code");
    assert!(matches!(
        decoded.body,
        AdminResponseBody::Error {
            code: AdminErrorCode::TcpPortConflict,
            ..
        }
    ));
}

#[test]
fn invalid_mapping_enums_are_rejected() {
    // Invalid mode value.
    let payload = raw_show_payload(raw_mapping("turbo", "active"));
    assert_eq!(
        decode_response(&payload),
        Err(AdminDecodeError::InvalidMessage)
    );
    // Invalid state value.
    let payload = raw_show_payload(raw_mapping("auto", "weird"));
    assert_eq!(
        decode_response(&payload),
        Err(AdminDecodeError::InvalidMessage)
    );
    // Both invalid.
    let payload = raw_show_payload(raw_mapping("MANUAL", "ACTIVE"));
    assert_eq!(
        decode_response(&payload),
        Err(AdminDecodeError::InvalidMessage)
    );
    // Valid values decode.
    let payload = raw_show_payload(raw_mapping("manual", "conflict"));
    let decoded = decode_response(&payload).expect("decode valid mapping view");
    assert_eq!(
        decoded,
        v15_response(AdminResponseBody::TcpMappingShow {
            mapping: TcpMappingView {
                source_node_id: NODE_B.to_owned(),
                entry_id: "webui".to_owned(),
                assigned_port: Some(50001),
                mode: MappingMode::Manual,
                state: MappingState::Conflict,
                last_error: None,
            },
        })
    );
}

#[test]
fn unknown_fields_in_new_messages_are_ignored() {
    // The unknown-field rule stays in force for the new view: an extra field
    // inside a known mapping must not break decoding.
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

    let payload = rmp_serde::to_vec_named(&RawEnvelope {
        protocol: V15,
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
    })
    .expect("encode future view");
    assert_eq!(
        decode_response(&payload),
        Ok(v15_response(AdminResponseBody::TcpMappingShow {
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
