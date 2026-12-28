//! P5 WebSocket wire-form codec tests (CAB-008/014, frozen wire contract).
//!
//! Covers the frozen contract §5.2 fixture expectations for the new codec:
//! - the WebSocket-form `service.invoke` (`ws:` path prefix + `upgrade:
//!   "websocket"`) decodes, validates and re-encodes byte-identically;
//! - the `ws:` prefix and the `upgrade` field must agree (pairing rules),
//!   so a WS-form frame can never be misread as a plain invoke and a
//!   field-only form can never be ignored by an old endpoint;
//! - `service.accept` carries the optional `upgrade` confirmation while the
//!   plain empty body keeps its existing bytes (sample regression lives in
//!   `service_protocol.rs`);
//! - the new `not_implemented` reject code round-trips and the existing
//!   seven codes keep their semantics;
//! - malformed forms (bad value, non-string value, duplicate key, bad path,
//!   over-long path) fail closed at decode or validation.
//!
//! Adversarial frames are hand-encoded MessagePack so duplicate keys and
//! invalid values can be expressed without serde's map overwrite semantics.

use nexcab_protocol::message::{
    MessageError, NodeMessage, ServiceAccept, ServiceInvoke, ServiceReject, ServiceRejectCode,
    UpgradeKind, ValidationError, decode_message, encode_message,
};
use nexcab_protocol::version::{
    CapabilityMap, ProtocolVersion, negotiate_capabilities, websocket_capability_map,
    websocket_enabled,
};

const GRANT_ID: &str = "c7d8e9f00123456789abcdef0123456789abcdef0123456789abcdef01234567";

// ===== hand-rolled MessagePack helpers =====

fn push_map(vec: &mut Vec<u8>, entries: usize) {
    assert!(entries < 16);
    vec.push(0x80 | entries as u8);
}

fn push_str(vec: &mut Vec<u8>, text: &str) {
    let bytes = text.as_bytes();
    if bytes.len() < 32 {
        vec.push(0xa0 | bytes.len() as u8);
    } else {
        assert!(bytes.len() < 256);
        vec.push(0xd9);
        vec.push(bytes.len() as u8);
    }
    vec.extend_from_slice(bytes);
}

fn push_int(vec: &mut Vec<u8>, value: i64) {
    // positive fixint range only; sufficient for the shape probes here.
    assert!((0..128).contains(&value));
    vec.push(value as u8);
}

/// Wraps an inner message value in the explicit node outer envelope.
fn node_outer(inner: &[u8]) -> Vec<u8> {
    let mut outer = Vec::new();
    push_map(&mut outer, 2);
    push_str(&mut outer, "envelope");
    push_str(&mut outer, nexcab_protocol::message::NODE_ENVELOPE);
    push_str(&mut outer, "message");
    outer.extend_from_slice(inner);
    outer
}

/// Encodes a `service.invoke` message whose body is a named map with the given
/// entries, preserving insertion order and allowing duplicate keys.
fn service_invoke_wire(entries: &[(&str, WireValue<'_>)]) -> Vec<u8> {
    let mut envelope = Vec::new();
    push_map(&mut envelope, 2);
    push_str(&mut envelope, "type");
    push_str(&mut envelope, "service.invoke");
    push_str(&mut envelope, "body");
    push_map(&mut envelope, entries.len());
    for (key, value) in entries {
        push_str(&mut envelope, key);
        match value {
            WireValue::Str(text) => push_str(&mut envelope, text),
            WireValue::Int(number) => push_int(&mut envelope, *number),
        }
    }
    node_outer(&envelope)
}

enum WireValue<'a> {
    Str(&'a str),
    Int(i64),
}

// ===== positive WebSocket form =====

/// The frozen contract's positive `service_invoke_websocket` fixture shape:
/// decode, validate and re-encode must be byte-identical.
#[test]
fn service_invoke_websocket_form_roundtrips() {
    let message = NodeMessage::ServiceInvoke(ServiceInvoke {
        service_path: "ws:/rt/".to_owned(),
        grant_id: Some(GRANT_ID.to_owned()),
        upgrade: Some(UpgradeKind::WebSocket),
    });
    let payload = encode_message(&message).expect("encode WS-form invoke");
    let decoded = decode_message(&payload).expect("decode WS-form invoke");
    assert_eq!(decoded, message);
    let reencoded = encode_message(&decoded).expect("re-encode WS-form invoke");
    assert_eq!(
        reencoded, payload,
        "WS-form re-encode must be byte-identical"
    );

    // The wire bytes carry the reserved prefix and the explicit intent.
    let text = String::from_utf8_lossy(&payload);
    assert!(text.contains("service_path"), "path key must survive");
    assert!(text.contains("ws:/rt/"), "prefix must survive on the wire");
    assert!(
        text.contains("websocket"),
        "intent must survive on the wire"
    );

    // Typed helpers agree with the wire form.
    let NodeMessage::ServiceInvoke(invoke) = &decoded else {
        panic!("expected service.invoke");
    };
    assert!(invoke.is_websocket_form());
    assert_eq!(invoke.websocket_registered_path(), Some("/rt/"));
    assert_eq!(invoke.upgrade, Some(UpgradeKind::WebSocket));
    assert_eq!(UpgradeKind::WebSocket.as_str(), "websocket");
}

/// A plain invoke keeps its exact bytes: the new optional field is omitted
/// when absent (the sample regression in `service_protocol.rs` covers the
/// frozen hex fixtures; this checks the typed round trip).
#[test]
fn plain_invoke_encoding_omits_upgrade_field() {
    let message = NodeMessage::ServiceInvoke(ServiceInvoke {
        service_path: "/rt/".to_owned(),
        grant_id: Some(GRANT_ID.to_owned()),
        upgrade: None,
    });
    let payload = encode_message(&message).expect("encode plain invoke");
    let decoded = decode_message(&payload).expect("decode plain invoke");
    assert_eq!(decoded, message);
    let text = String::from_utf8_lossy(&payload);
    assert!(
        !text.contains("upgrade"),
        "plain invoke must not carry the upgrade key"
    );
}

// ===== pairing rules (fail closed) =====

/// `ws:` prefix without the explicit intent is rejected: the field-only
/// bypass is impossible because the prefix forces the field.
#[test]
fn ws_prefix_without_upgrade_is_rejected() {
    let message = NodeMessage::ServiceInvoke(ServiceInvoke {
        service_path: "ws:/rt/".to_owned(),
        grant_id: Some(GRANT_ID.to_owned()),
        upgrade: None,
    });
    let error = encode_message(&message).expect_err("ws: prefix without upgrade");
    assert!(
        matches!(
            error,
            MessageError::Validate(ValidationError::UpgradeIntentMismatch)
        ),
        "unexpected error: {error:?}"
    );
}

/// A plain path carrying the intent is rejected: the field-only form must
/// never be ignorable by an old endpoint into a plain call.
#[test]
fn plain_path_with_upgrade_is_rejected() {
    let message = NodeMessage::ServiceInvoke(ServiceInvoke {
        service_path: "/rt/".to_owned(),
        grant_id: Some(GRANT_ID.to_owned()),
        upgrade: Some(UpgradeKind::WebSocket),
    });
    let error = encode_message(&message).expect_err("plain path with upgrade");
    assert!(
        matches!(
            error,
            MessageError::Validate(ValidationError::UpgradeIntentMismatch)
        ),
        "unexpected error: {error:?}"
    );
}

/// The same two mismatched forms fail closed when they arrive as raw wire
/// bytes (the shape layer passes them through; validation rejects them).
#[test]
fn mismatched_pairing_fails_closed_on_the_wire() {
    // ws:/rt/ without the upgrade key.
    let bytes = service_invoke_wire(&[
        ("service_path", WireValue::Str("ws:/rt/")),
        ("grant_id", WireValue::Str(GRANT_ID)),
    ]);
    let error = decode_message(&bytes).expect_err("ws: prefix without upgrade key");
    assert!(
        matches!(
            error,
            MessageError::Validate(ValidationError::UpgradeIntentMismatch)
        ),
        "unexpected error: {error:?}"
    );

    // /rt/ with the upgrade key.
    let bytes = service_invoke_wire(&[
        ("service_path", WireValue::Str("/rt/")),
        ("grant_id", WireValue::Str(GRANT_ID)),
        ("upgrade", WireValue::Str("websocket")),
    ]);
    let error = decode_message(&bytes).expect_err("plain path with upgrade key");
    assert!(
        matches!(
            error,
            MessageError::Validate(ValidationError::UpgradeIntentMismatch)
        ),
        "unexpected error: {error:?}"
    );
}

/// An unknown upgrade value is rejected at decode (the enum admits only
/// `"websocket"`); a non-string value is rejected at shape validation.
#[test]
fn bad_upgrade_value_is_rejected() {
    let bytes = service_invoke_wire(&[
        ("service_path", WireValue::Str("ws:/rt/")),
        ("grant_id", WireValue::Str(GRANT_ID)),
        ("upgrade", WireValue::Str("h2")),
    ]);
    let error = decode_message(&bytes).expect_err("upgrade \"h2\" must be rejected");
    assert!(
        matches!(error, MessageError::Decode(_)),
        "expected a decode error for the unknown enum value, got {error:?}"
    );

    // Non-string upgrade value: shape validation rejects the body key.
    let bytes = service_invoke_wire(&[
        ("service_path", WireValue::Str("ws:/rt/")),
        ("grant_id", WireValue::Str(GRANT_ID)),
        ("upgrade", WireValue::Int(1)),
    ]);
    let error = decode_message(&bytes).expect_err("non-string upgrade must be rejected");
    assert!(
        matches!(
            error,
            MessageError::InvalidShape {
                path: "service.invoke.upgrade",
                ..
            }
        ),
        "expected InvalidShape at service.invoke.upgrade, got {error:?}"
    );

    // Case sensitivity: "WebSocket" is not the frozen wire value.
    let bytes = service_invoke_wire(&[
        ("service_path", WireValue::Str("ws:/rt/")),
        ("grant_id", WireValue::Str(GRANT_ID)),
        ("upgrade", WireValue::Str("WebSocket")),
    ]);
    assert!(
        decode_message(&bytes).is_err(),
        "case-mismatched upgrade value must be rejected"
    );
}

/// A duplicated `upgrade` key in the invoke body is rejected as a duplicate
/// key before typed conversion can overwrite it.
#[test]
fn duplicate_upgrade_key_is_rejected() {
    let bytes = service_invoke_wire(&[
        ("service_path", WireValue::Str("ws:/rt/")),
        ("grant_id", WireValue::Str(GRANT_ID)),
        ("upgrade", WireValue::Str("websocket")),
        ("upgrade", WireValue::Str("websocket")),
    ]);
    match decode_message(&bytes) {
        Err(MessageError::DuplicateKey { path, key }) => {
            assert_eq!(path, "service.invoke.body");
            assert_eq!(key, "upgrade");
        }
        other => panic!("expected DuplicateKey on service.invoke.body, got {other:?}"),
    }
}

/// Path-shape failures for the WS form: empty registered path, a path not
/// starting with `/`, and a nested `ws:` prefix all map to the existing
/// `InvalidServicePath` category.
#[test]
fn ws_form_bad_path_shapes_are_rejected() {
    for path in ["ws:", "ws:rt/", "ws:ws:/rt/"] {
        let message = NodeMessage::ServiceInvoke(ServiceInvoke {
            service_path: path.to_owned(),
            grant_id: Some(GRANT_ID.to_owned()),
            upgrade: Some(UpgradeKind::WebSocket),
        });
        let error = encode_message(&message)
            .err()
            .unwrap_or_else(|| panic!("path {path:?} must be rejected"));
        assert!(
            matches!(
                error,
                MessageError::Validate(ValidationError::InvalidServicePath)
            ),
            "{path:?}: expected InvalidServicePath, got {error:?}"
        );
    }
}

/// Total-length bound: a WS path of exactly 4096 bytes (including the
/// `ws:` prefix) is at the bound and accepted; one byte beyond is rejected.
#[test]
fn ws_form_total_length_bound_is_4096() {
    let exact = format!("ws:/{}", "/".repeat(4096 - 3 - 1));
    assert_eq!(exact.len(), 4096);
    let message = NodeMessage::ServiceInvoke(ServiceInvoke {
        service_path: exact,
        grant_id: Some(GRANT_ID.to_owned()),
        upgrade: Some(UpgradeKind::WebSocket),
    });
    encode_message(&message).expect("4096-byte WS path is at the bound");
    let over = format!("ws:/{}", "/".repeat(4096 - 3));
    assert_eq!(over.len(), 4097);
    let message = NodeMessage::ServiceInvoke(ServiceInvoke {
        service_path: over,
        grant_id: Some(GRANT_ID.to_owned()),
        upgrade: Some(UpgradeKind::WebSocket),
    });
    assert!(
        encode_message(&message).is_err(),
        "4097-byte WS path must exceed the bound"
    );
}

/// Unknown body fields keep being ignored (additive compatibility), while
/// the known `upgrade` key is shape-validated.
#[test]
fn unknown_invoke_fields_remain_ignored() {
    let bytes = service_invoke_wire(&[
        ("service_path", WireValue::Str("/rt/")),
        ("grant_id", WireValue::Str(GRANT_ID)),
        ("future_field", WireValue::Str("x")),
    ]);
    let message = decode_message(&bytes).expect("unknown field must be ignored");
    let NodeMessage::ServiceInvoke(invoke) = &message else {
        panic!("expected service.invoke");
    };
    assert_eq!(invoke.service_path, "/rt/");
    assert_eq!(invoke.upgrade, None);
}

// ===== service.accept confirmation =====

/// The positive `service_accept_websocket` fixture shape: the confirmation
/// round-trips byte-identically.
#[test]
fn service_accept_websocket_confirmation_roundtrips() {
    let message = NodeMessage::ServiceAccept(ServiceAccept {
        upgrade: Some(UpgradeKind::WebSocket),
    });
    let payload = encode_message(&message).expect("encode WS accept");
    let decoded = decode_message(&payload).expect("decode WS accept");
    assert_eq!(decoded, message);
    let reencoded = encode_message(&decoded).expect("re-encode WS accept");
    assert_eq!(reencoded, payload, "WS accept re-encode must be identical");
    let text = String::from_utf8_lossy(&payload);
    assert!(text.contains("websocket"));
}

/// A plain admission keeps the empty body: the upgrade key is omitted and
/// the frozen `service_accept.frame.hex` sample stays byte-identical (that
/// regression lives in `service_protocol.rs`).
#[test]
fn plain_accept_encoding_is_unchanged() {
    let message = NodeMessage::ServiceAccept(ServiceAccept { upgrade: None });
    let payload = encode_message(&message).expect("encode plain accept");
    let decoded = decode_message(&payload).expect("decode plain accept");
    assert_eq!(decoded, message);
    let text = String::from_utf8_lossy(&payload);
    assert!(
        !text.contains("upgrade"),
        "plain accept must not carry the upgrade key"
    );
    // The envelope is the same two-key shape as before.
    assert_eq!(payload[0], 0x82, "envelope must stay a two-key map");
}

/// An unknown or non-string `upgrade` value on `service.accept` fails
/// closed; a duplicated key is rejected as a duplicate key.
#[test]
fn bad_accept_upgrade_is_rejected() {
    // Unknown value.
    let mut bytes = Vec::new();
    push_map(&mut bytes, 2);
    push_str(&mut bytes, "type");
    push_str(&mut bytes, "service.accept");
    push_str(&mut bytes, "body");
    push_map(&mut bytes, 1);
    push_str(&mut bytes, "upgrade");
    push_str(&mut bytes, "h2");
    let bytes = node_outer(&bytes);
    let error = decode_message(&bytes).expect_err("accept upgrade \"h2\" must be rejected");
    assert!(
        matches!(error, MessageError::Decode(_)),
        "expected decode error, got {error:?}"
    );

    // Non-string value.
    let mut bytes = Vec::new();
    push_map(&mut bytes, 2);
    push_str(&mut bytes, "type");
    push_str(&mut bytes, "service.accept");
    push_str(&mut bytes, "body");
    push_map(&mut bytes, 1);
    push_str(&mut bytes, "upgrade");
    push_int(&mut bytes, 1);
    let bytes = node_outer(&bytes);
    let error = decode_message(&bytes).expect_err("non-string accept upgrade");
    assert!(
        matches!(
            error,
            MessageError::InvalidShape {
                path: "service.accept.upgrade",
                ..
            }
        ),
        "expected InvalidShape at service.accept.upgrade, got {error:?}"
    );

    // Duplicate key.
    let mut bytes = Vec::new();
    push_map(&mut bytes, 2);
    push_str(&mut bytes, "type");
    push_str(&mut bytes, "service.accept");
    push_str(&mut bytes, "body");
    push_map(&mut bytes, 2);
    push_str(&mut bytes, "upgrade");
    push_str(&mut bytes, "websocket");
    push_str(&mut bytes, "upgrade");
    push_str(&mut bytes, "websocket");
    let bytes = node_outer(&bytes);
    match decode_message(&bytes) {
        Err(MessageError::DuplicateKey { path, key }) => {
            assert_eq!(path, "service.accept.body");
            assert_eq!(key, "upgrade");
        }
        other => panic!("expected DuplicateKey on service.accept.body, got {other:?}"),
    }
}

// ===== capability negotiation matrix =====

fn caps(entries: &[(&str, Vec<u32>)]) -> CapabilityMap {
    entries
        .iter()
        .map(|(name, versions)| ((*name).to_string(), versions.clone()))
        .collect::<CapabilityMap>()
}

/// Both sides declare `websocket:[1]`: negotiation selects version 1 and the
/// production predicate enables WS on protocol 1.0 and future minors; tcp results are
/// unaffected.
#[test]
fn websocket_negotiation_both_sides() {
    let mut local = caps(&[("tcp", vec![1]), ("tcp.complete", vec![1])]);
    for (name, versions) in websocket_capability_map() {
        local.insert(name, versions);
    }
    let peer = local.clone();
    let result = negotiate_capabilities(&local, &peer).expect("negotiate");
    assert_eq!(result.get("websocket"), Some(&1));
    assert_eq!(result.get("tcp"), Some(&1));
    assert_eq!(result.get("tcp.complete"), Some(&1));
    // No minor gate: protocol 1.0 and future same-major minors enable WS.
    for minor in [0, 1, 2] {
        assert!(websocket_enabled(ProtocolVersion::new(1, minor), &result));
    }
    assert!(!websocket_enabled(ProtocolVersion::new(2, 0), &result));
}

/// One side declares the capability and the peer does not: no common
/// version, WS disabled, other capability results unchanged.
#[test]
fn websocket_negotiation_one_sided() {
    let local = websocket_capability_map();
    let peer = caps(&[("tcp", vec![1])]);
    let result = negotiate_capabilities(&local, &peer).expect("negotiate");
    assert!(!result.contains_key("websocket"));
    assert!(!websocket_enabled(ProtocolVersion::new(1, 0), &result));
    // The reverse direction behaves identically.
    let result = negotiate_capabilities(&peer, &local).expect("negotiate");
    assert!(!result.contains_key("websocket"));
}

/// Version mismatch (`[1]` vs `[2]`): no common version, WS disabled without
/// erroring the handshake.
#[test]
fn websocket_negotiation_version_mismatch() {
    let local = caps(&[("websocket", vec![1])]);
    let peer = caps(&[("websocket", vec![2])]);
    let result = negotiate_capabilities(&local, &peer).expect("mismatch must not error");
    assert!(!result.contains_key("websocket"));
    assert!(!websocket_enabled(ProtocolVersion::new(1, 2), &result));
}

/// Highest common version: `[1]` vs `[1,2]` selects 1. A negotiated version
/// other than 1 never enables the version-1 implementation.
#[test]
fn websocket_negotiation_highest_common_version() {
    let local = caps(&[("websocket", vec![1])]);
    let peer = caps(&[("websocket", vec![1, 2])]);
    let result = negotiate_capabilities(&local, &peer).expect("negotiate");
    assert_eq!(result.get("websocket"), Some(&1));
    assert!(websocket_enabled(ProtocolVersion::new(1, 0), &result));

    let local = caps(&[("websocket", vec![1, 2])]);
    let peer = caps(&[("websocket", vec![2])]);
    let result = negotiate_capabilities(&local, &peer).expect("negotiate");
    assert_eq!(result.get("websocket"), Some(&2));
    assert!(
        !websocket_enabled(ProtocolVersion::new(1, 2), &result),
        "a negotiated version other than 1 must not enable WS"
    );
}

/// Generation change: a reconnect whose new hello lacks the capability (or
/// whose ready confirms no websocket) disables WS for that generation; the
/// predicate is evaluated per negotiated map, never inherited.
#[test]
fn websocket_negotiation_generation_change() {
    let with_ws = websocket_capability_map();
    let without_ws = CapabilityMap::new();
    let peer = with_ws.clone();

    let result = negotiate_capabilities(&with_ws, &peer).expect("negotiate");
    assert_eq!(result.get("websocket"), Some(&1));
    assert!(websocket_enabled(ProtocolVersion::new(1, 0), &result));

    // Reconnect: local no longer declares the capability.
    let result = negotiate_capabilities(&without_ws, &peer).expect("negotiate");
    assert!(!result.contains_key("websocket"));
    assert!(!websocket_enabled(ProtocolVersion::new(1, 0), &result));
}

/// The new reject code is additive: it encodes as `not_implemented`, and an
/// old endpoint that does not know the code fails closed as a decode error
/// (the frozen `reject_service_reject_unknown_code` sample covers the
/// unknown-code path in `service_protocol.rs`).
#[test]
fn not_implemented_reject_code_is_additive() {
    let message = NodeMessage::ServiceReject(ServiceReject {
        code: ServiceRejectCode::NotImplemented,
    });
    let payload = encode_message(&message).expect("encode not_implemented");
    let decoded = decode_message(&payload).expect("decode not_implemented");
    assert_eq!(decoded, message);
    let text = String::from_utf8_lossy(&payload);
    assert!(text.contains("not_implemented"));
    // The wire name is exactly the frozen snake_case value.
    assert_eq!(
        ServiceRejectCode::NotImplemented.as_str(),
        "not_implemented"
    );
}

#[test]
fn legacy_flat_websocket_frames_are_rejected_at_outer_envelope() {
    // Old flat service.invoke wire value (inner envelope only, no outer map).
    let mut flat = Vec::new();
    push_map(&mut flat, 2);
    push_str(&mut flat, "type");
    push_str(&mut flat, "service.invoke");
    push_str(&mut flat, "body");
    push_map(&mut flat, 2);
    push_str(&mut flat, "service_path");
    push_str(&mut flat, "ws:/rt/");
    push_str(&mut flat, "upgrade");
    push_str(&mut flat, "websocket");
    assert!(matches!(
        decode_message(&flat),
        Err(MessageError::UnsupportedEnvelope { .. })
    ));

    // Legacy flat sample file from the repository fixtures.
    let legacy = include_str!(concat!(
        "../../../docs/protocols/samples/legacy_service_invoke_v1_1.frame.hex"
    ));
    let digits: Vec<u8> = legacy
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    let frame: Vec<u8> = digits
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ascii");
            u8::from_str_radix(pair, 16).expect("hex")
        })
        .collect();
    let payload = &frame[4..];
    assert!(matches!(
        decode_message(payload),
        Err(MessageError::UnsupportedEnvelope { .. })
    ));
}
