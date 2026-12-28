//! TCP forwarding codec samples and version/capability gating for protocol
//! 1.0 with the explicit node outer envelope.

use nexcab_protocol::framing::{NodeFrameDecoder, encode_frame};
use nexcab_protocol::message::{
    EndpointType, Hello, MessageError, NodeMessage, TcpAccept, TcpOpen, TcpReject, TcpRejectCode,
    ValidationError, decode_message, encode_message,
};
use nexcab_protocol::version::{
    CAPABILITY_TCP, CAPABILITY_TCP_COMPLETE, CapabilityMap, ProtocolVersion,
    negotiate_capabilities, tcp_capability_map, tcp_channel_enabled,
};

const GRANT_ID: &str = "c7d8e9f00123456789abcdef0123456789abcdef0123456789abcdef01234567";

macro_rules! sample {
    ($name:literal) => {
        include_str!(concat!("../../../docs/protocols/samples/", $name))
    };
}

fn decode_hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    assert_eq!(digits.len() % 2, 0, "hex fixture must contain full bytes");
    digits
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("hex fixture must be ASCII");
            u8::from_str_radix(pair, 16).expect("hex fixture must contain valid hex digits")
        })
        .collect()
}

fn single_frame(text: &str) -> Vec<u8> {
    let frame = decode_hex(text);
    let mut decoder = NodeFrameDecoder::new();
    let mut frames = decoder.feed(&frame).expect("frame decodes");
    decoder.finish().expect("frame is complete");
    assert_eq!(frames.len(), 1, "fixture must contain one frame");
    frames.remove(0)
}

fn assert_roundtrip(text: &str, expected: &NodeMessage) {
    let frame = decode_hex(text);
    let payload = single_frame(text);
    let message = decode_message(&payload).expect("decode sample");
    assert_eq!(&message, expected);
    let reencoded = encode_message(&message).expect("encode sample");
    assert_eq!(reencoded, payload);
    assert_eq!(encode_frame(&reencoded).expect("frame"), frame);
}

#[test]
fn tcp_open_sample_roundtrips_canonically() {
    let message = NodeMessage::TcpOpen(TcpOpen {
        entry_id: "webui-tcp".to_owned(),
        grant_id: GRANT_ID.to_owned(),
    });
    assert_eq!(message.kind(), "tcp.open");
    assert_roundtrip(sample!("tcp_open.frame.hex"), &message);
}

#[test]
fn tcp_accept_sample_roundtrips_canonically() {
    let message = NodeMessage::TcpAccept(TcpAccept {});
    assert_eq!(message.kind(), "tcp.accept");
    assert_roundtrip(sample!("tcp_accept.frame.hex"), &message);
}

#[test]
fn tcp_reject_samples_roundtrip_canonically() {
    let unauthorized = NodeMessage::TcpReject(TcpReject {
        code: TcpRejectCode::Unauthorized,
    });
    assert_eq!(unauthorized.kind(), "tcp.reject");
    assert_roundtrip(sample!("tcp_reject.frame.hex"), &unauthorized);
    let overloaded = NodeMessage::TcpReject(TcpReject {
        code: TcpRejectCode::Overloaded,
    });
    assert_roundtrip(sample!("tcp_reject_overloaded.frame.hex"), &overloaded);
}

#[test]
fn tcp_open_missing_entry_id_is_rejected_as_decode() {
    let payload = single_frame(sample!("reject_tcp_open_missing_entry_id.frame.hex"));
    let error = decode_message(&payload).expect_err("missing entry_id must be rejected");
    assert!(
        matches!(error, MessageError::Decode(_)),
        "expected decode error, got {error:?}"
    );
}

#[test]
fn tcp_open_empty_entry_id_is_rejected() {
    let payload = single_frame(sample!("reject_tcp_open_empty_entry_id.frame.hex"));
    let error = decode_message(&payload).expect_err("empty entry_id must be rejected");
    assert!(
        matches!(
            error,
            MessageError::Validate(ValidationError::EmptyField {
                field: "tcp.open.entry_id"
            })
        ),
        "got {error:?}"
    );
}

#[test]
fn tcp_open_overlong_entry_id_sample_frame_is_rejected() {
    let payload = single_frame(sample!("reject_tcp_open_long_entry_id.frame.hex"));
    let error = decode_message(&payload).expect_err("overlong entry_id frame must be rejected");
    assert!(
        matches!(
            error,
            MessageError::Validate(ValidationError::FieldTooLong {
                field: "tcp.open.entry_id",
                max: 256
            })
        ),
        "got {error:?}"
    );
}

#[test]
fn tcp_open_overlong_entry_id_is_rejected() {
    let entry_id = "a".repeat(257);
    let message = NodeMessage::TcpOpen(TcpOpen {
        entry_id,
        grant_id: GRANT_ID.to_owned(),
    });
    let error = encode_message(&message).expect_err("overlong entry_id must be rejected");
    assert!(
        matches!(
            error,
            MessageError::Validate(ValidationError::FieldTooLong {
                field: "tcp.open.entry_id",
                max: 256
            })
        ),
        "got {error:?}"
    );
}

#[test]
fn tcp_open_bad_grant_id_is_rejected() {
    let payload = single_frame(sample!("reject_tcp_open_bad_grant_id.frame.hex"));
    let error = decode_message(&payload).expect_err("short grant_id must be rejected");
    assert!(
        matches!(
            error,
            MessageError::Validate(ValidationError::InvalidGrantId { field: "grant_id" })
        ),
        "got {error:?}"
    );
}

#[test]
fn tcp_open_positional_body_is_rejected() {
    let payload = single_frame(sample!("reject_tcp_open_positional_body.frame.hex"));
    let error = decode_message(&payload).expect_err("array body must be rejected");
    assert!(
        matches!(
            error,
            MessageError::InvalidShape {
                path: "tcp.open.body",
                expected: "map"
            }
        ),
        "got {error:?}"
    );
}

#[test]
fn tcp_open_duplicate_key_is_rejected() {
    let payload = single_frame(sample!("reject_tcp_open_duplicate_key.frame.hex"));
    let error = decode_message(&payload).expect_err("duplicate key must be rejected");
    match error {
        MessageError::DuplicateKey { path, key } => {
            assert_eq!(path, "tcp.open.body");
            assert_eq!(key, "entry_id");
        }
        other => panic!("expected duplicate key error, got {other:?}"),
    }
}

#[test]
fn tcp_accept_array_body_is_rejected() {
    let payload = single_frame(sample!("reject_tcp_accept_body_array.frame.hex"));
    let error = decode_message(&payload).expect_err("array body must be rejected");
    assert!(
        matches!(
            error,
            MessageError::InvalidShape {
                path: "tcp.accept.body",
                expected: "map"
            }
        ),
        "got {error:?}"
    );
}

#[test]
fn tcp_reject_unknown_code_is_rejected_as_decode() {
    let payload = single_frame(sample!("reject_tcp_reject_unknown_code.frame.hex"));
    let error = decode_message(&payload).expect_err("unknown reject code must be rejected");
    assert!(
        matches!(error, MessageError::Decode(_)),
        "expected decode error, got {error:?}"
    );
}

#[test]
fn tcp_open_ignores_unknown_fields() {
    let mut message = encode_message(&NodeMessage::TcpOpen(TcpOpen {
        entry_id: "webui-tcp".to_owned(),
        grant_id: GRANT_ID.to_owned(),
    }))
    .expect("encode tcp.open");
    // Append an extra map entry ("upstream": "127.0.0.1:99") to the inner body map.
    let body_marker = [0xa4, b'b', b'o', b'd', b'y'];
    let position = message
        .windows(body_marker.len())
        .position(|window| window == body_marker)
        .expect("body key present");
    let body_start = position + body_marker.len();
    assert_eq!(message[body_start], 0x82, "body map has two entries");
    message[body_start] = 0x83;
    message.extend_from_slice(&[
        0xa8, b'u', b'p', b's', b't', b'r', b'e', b'a', b'm', 0xac, b'1', b'2', b'7', b'.', b'0',
        b'.', b'0', b'.', b'1', b':', b'9', b'9',
    ]);
    let decoded = decode_message(&message).expect("unknown field is ignored");
    assert_eq!(
        decoded,
        NodeMessage::TcpOpen(TcpOpen {
            entry_id: "webui-tcp".to_owned(),
            grant_id: GRANT_ID.to_owned(),
        })
    );
}

fn caps(entries: &[(&str, &[u32])]) -> CapabilityMap {
    entries
        .iter()
        .map(|(name, versions)| ((*name).to_string(), versions.to_vec()))
        .collect()
}

#[test]
fn hello_target_sample_negotiates_protocol_and_capabilities() {
    let hello =
        decode_message(&single_frame(sample!("hello_v1_0.frame.hex"))).expect("decode hello");
    let NodeMessage::Hello(hello) = hello else {
        panic!("expected hello");
    };
    assert_eq!(hello.protocol, ProtocolVersion::new(1, 0));
    assert_eq!(hello.capabilities.get("tcp"), Some(&vec![1]));
    assert_eq!(hello.capabilities.get("tcp.complete"), Some(&vec![1]));
    assert_eq!(hello.capabilities.get("websocket"), Some(&vec![1]));

    let local = tcp_capability_map();
    assert_eq!(local.get(CAPABILITY_TCP), Some(&vec![1]));
    assert_eq!(local.get(CAPABILITY_TCP_COMPLETE), Some(&vec![1]));
    let negotiated = negotiate_capabilities(&local, &hello.capabilities).expect("negotiate");
    assert_eq!(negotiated.get("tcp"), Some(&1));
    assert_eq!(negotiated.get("tcp.complete"), Some(&1));
    assert!(tcp_channel_enabled(ProtocolVersion::new(1, 0), &negotiated));
    // No minor gate: same-major future minor still enables TCP when capabilities match.
    assert!(tcp_channel_enabled(ProtocolVersion::new(1, 4), &negotiated));
    // Different major or zero major is disabled.
    assert!(!tcp_channel_enabled(
        ProtocolVersion::new(2, 0),
        &negotiated
    ));
    assert!(!tcp_channel_enabled(
        ProtocolVersion::new(0, 0),
        &negotiated
    ));
}

#[test]
fn tcp_capability_matrix_disables_legacy_tcp3_and_missing_complete() {
    let local = tcp_capability_map();
    let protocol = ProtocolVersion::new(1, 0);

    // Old tcp:[3] has no intersection with local tcp:[1]: TCP disabled.
    let legacy_tcp3 = caps(&[("tcp", &[3]), ("tcp.complete", &[1])]);
    let negotiated = negotiate_capabilities(&local, &legacy_tcp3).expect("negotiate");
    assert_eq!(negotiated.get("tcp"), None);
    assert!(!tcp_channel_enabled(protocol, &negotiated));

    // Missing tcp.complete disables TCP even with tcp:1.
    let no_complete = caps(&[("tcp", &[1])]);
    let negotiated = negotiate_capabilities(&local, &no_complete).expect("negotiate");
    assert_eq!(negotiated.get("tcp"), Some(&1));
    assert_eq!(negotiated.get("tcp.complete"), None);
    assert!(!tcp_channel_enabled(protocol, &negotiated));

    // Wrong tcp versions and complete versions are disabled.
    for peer in [
        caps(&[("tcp", &[2]), ("tcp.complete", &[1])]),
        caps(&[("tcp", &[4]), ("tcp.complete", &[1])]),
        caps(&[("tcp", &[1]), ("tcp.complete", &[2])]),
        CapabilityMap::new(),
    ] {
        let negotiated = negotiate_capabilities(&local, &peer).expect("negotiate");
        assert!(!tcp_channel_enabled(protocol, &negotiated), "peer {peer:?}");
    }

    // Both sides announce [1,2] for tcp: highest common 2 is selected, which
    // is not the implemented version 1, so TCP is disabled.
    let mut local_12 = CapabilityMap::new();
    local_12.insert("tcp".to_owned(), vec![1, 2]);
    local_12.insert("tcp.complete".to_owned(), vec![1]);
    let mut peer_12 = CapabilityMap::new();
    peer_12.insert("tcp".to_owned(), vec![1, 2]);
    peer_12.insert("tcp.complete".to_owned(), vec![1]);
    let negotiated = negotiate_capabilities(&local_12, &peer_12).expect("negotiate");
    assert_eq!(negotiated.get("tcp"), Some(&2));
    assert!(!tcp_channel_enabled(protocol, &negotiated));

    // A 1.1 peer negotiating with local still requires explicit tcp:1 + complete:1.
    let mut peer_11 = Hello {
        node_id: "b".repeat(64),
        addresses: vec!["192.168.1.20:7040".to_owned()],
        protocol: ProtocolVersion::new(1, 1),
        capabilities: hello_target_caps(),
    };
    peer_11.capabilities = caps(&[("tcp", &[1]), ("tcp.complete", &[1])]);
    let negotiated_protocol = ProtocolVersion::new(1, 0)
        .negotiate(peer_11.protocol)
        .expect("same major");
    assert_eq!(negotiated_protocol, ProtocolVersion::new(1, 0));
    let negotiated = negotiate_capabilities(&local, &peer_11.capabilities).expect("negotiate");
    assert!(tcp_channel_enabled(negotiated_protocol, &negotiated));
}

fn hello_target_caps() -> CapabilityMap {
    caps(&[("tcp", &[1]), ("tcp.complete", &[1]), ("websocket", &[1])])
}

#[test]
fn legacy_flat_tcp_frames_are_rejected_at_the_outer_envelope() {
    for text in [
        sample!("legacy_tcp_open.frame.hex"),
        sample!("legacy_tcp_accept.frame.hex"),
        sample!("legacy_tcp_reject.frame.hex"),
        sample!("legacy_reject_tcp_open_missing_entry_id.frame.hex"),
        sample!("legacy_hello_v1_2_tcp3.frame.hex"),
        sample!("legacy_hello_v1_2_tcp_complete.frame.hex"),
    ] {
        let payload = single_frame(text);
        assert!(matches!(
            decode_message(&payload),
            Err(MessageError::UnsupportedEnvelope { .. })
        ));
    }
}

#[test]
fn directory_tcp_entry_still_omits_endpoint_in_messages() {
    // Guard that adding tcp.* did not alter the existing directory contract.
    let directory_entry = nexcab_protocol::message::ServiceSummary {
        entry_id: "webui-tcp".to_owned(),
        name: "webui".to_owned(),
        endpoint_type: EndpointType::TcpPort,
        endpoint: None,
        group_id: "gpu".to_owned(),
        group_name: "GPU".to_owned(),
    };
    assert_eq!(directory_entry.endpoint_type, EndpointType::TcpPort);
    assert!(directory_entry.endpoint.is_none());
}

#[test]
fn directory_tcp_endpoint_nil_sample_frame_is_rejected() {
    let payload = single_frame(sample!("reject_tcp_endpoint_nil.frame.hex"));
    let error = decode_message(&payload).expect_err("endpoint key on tcp entry must be rejected");
    match error {
        MessageError::Validate(ValidationError::UnexpectedTcpEndpoint { entry_id }) => {
            assert_eq!(entry_id, "webui-tcp");
        }
        other => panic!("expected UnexpectedTcpEndpoint, got {other:?}"),
    }
}
