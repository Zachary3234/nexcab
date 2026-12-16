//! Protocol 1.1 handshake and heartbeat codec samples plus compatibility
//! checks for the 1.0 baseline codec.

use std::collections::BTreeMap;

use nexcab_protocol::node_frame::{NodeFrameDecoder, encode_frame};
use nexcab_protocol::node_message::{
    MessageError, NodeMessage, ServiceInvoke, SessionHeartbeat, SessionReady, ValidationError,
    decode_message, encode_message,
};
use nexcab_protocol::version::ProtocolVersion;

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

fn single_frame(frame: &[u8]) -> Vec<u8> {
    let mut decoder = NodeFrameDecoder::new();
    let mut frames = decoder.feed(frame).expect("frame decodes");
    decoder.finish().expect("frame is complete");
    assert_eq!(frames.len(), 1, "fixture must contain one frame");
    frames.remove(0)
}

#[test]
fn session_ready_sample_roundtrips_canonically() {
    let frame = decode_hex(sample!("session_ready.frame.hex"));
    let payload = single_frame(&frame);
    let message = decode_message(&payload).expect("decode session.ready sample");
    let capabilities = BTreeMap::from([("file.transfer".to_string(), 2), ("tcp".to_string(), 2)]);
    let expected = NodeMessage::SessionReady(SessionReady {
        protocol: ProtocolVersion::new(1, 1),
        capabilities,
    });
    assert_eq!(message, expected);
    assert_eq!(message.kind(), "session.ready");
    let reencoded = encode_message(&message).expect("encode session.ready");
    assert_eq!(
        reencoded, payload,
        "re-encoded payload must be byte-identical"
    );
    assert_eq!(encode_frame(&reencoded).expect("frame"), frame);
}

#[test]
fn session_heartbeat_sample_roundtrips_canonically() {
    let frame = decode_hex(sample!("session_heartbeat.frame.hex"));
    let payload = single_frame(&frame);
    let message = decode_message(&payload).expect("decode session.heartbeat sample");
    let expected = NodeMessage::SessionHeartbeat(SessionHeartbeat { seq: 1 });
    assert_eq!(message, expected);
    assert_eq!(message.kind(), "session.heartbeat");
    let reencoded = encode_message(&message).expect("encode session.heartbeat");
    assert_eq!(reencoded, payload);
    assert_eq!(encode_frame(&reencoded).expect("frame"), frame);
}

#[test]
fn heartbeat_zero_seq_sample_is_rejected_by_validation() {
    let frame = decode_hex(sample!("reject_session_heartbeat_zero_seq.frame.hex"));
    let payload = single_frame(&frame);
    let error = decode_message(&payload).expect_err("seq=0 must be rejected");
    assert!(
        matches!(
            error,
            MessageError::Validate(ValidationError::NonPositiveHeartbeatSeq)
        ),
        "unexpected error: {error:?}"
    );
    let encode_error = encode_message(&NodeMessage::SessionHeartbeat(SessionHeartbeat { seq: 0 }))
        .expect_err("encoding seq=0 must fail");
    assert!(matches!(
        encode_error,
        MessageError::Validate(ValidationError::NonPositiveHeartbeatSeq)
    ));
}

#[test]
fn session_ready_protocol_1_0_sample_is_rejected_by_validation() {
    let frame = decode_hex(sample!("reject_session_ready_protocol_1_0.frame.hex"));
    let payload = single_frame(&frame);
    let error = decode_message(&payload).expect_err("ready with 1.0 must be rejected");
    match error {
        MessageError::Validate(ValidationError::UnsupportedProtocolVersion { version }) => {
            assert_eq!(version, ProtocolVersion::new(1, 0));
        }
        other => panic!("unexpected error: {other:?}"),
    }
    let encode_error = encode_message(&NodeMessage::SessionReady(SessionReady {
        protocol: ProtocolVersion::new(1, 0),
        capabilities: BTreeMap::new(),
    }))
    .expect_err("encoding ready with 1.0 must fail");
    assert!(matches!(
        encode_error,
        MessageError::Validate(ValidationError::UnsupportedProtocolVersion { .. })
    ));
}

#[test]
fn session_ready_rejects_zero_capability_version() {
    let message = NodeMessage::SessionReady(SessionReady {
        protocol: ProtocolVersion::new(1, 1),
        capabilities: BTreeMap::from([("tcp".to_string(), 0)]),
    });
    let error = encode_message(&message).expect_err("zero capability version is invalid");
    assert!(
        matches!(error, MessageError::Validate(_)),
        "error: {error:?}"
    );
}

#[test]
fn session_messages_reject_positional_bodies() {
    // `{"type": "session.ready", "body": []}`
    let ready_payload = decode_hex("82a474797065ad73657373696f6e2e7265616479a4626f647990");
    let error = decode_message(&ready_payload).expect_err("array body must be rejected");
    assert!(
        matches!(
            error,
            MessageError::InvalidShape {
                path: "session.ready.body",
                expected: "map"
            }
        ),
        "unexpected error: {error:?}"
    );

    // `{"type": "session.heartbeat", "body": []}`
    let heartbeat_payload =
        decode_hex("82a474797065b173657373696f6e2e686561727462656174a4626f647990");
    let error = decode_message(&heartbeat_payload).expect_err("array body must be rejected");
    assert!(
        matches!(
            error,
            MessageError::InvalidShape {
                path: "session.heartbeat.body",
                expected: "map"
            }
        ),
        "unexpected error: {error:?}"
    );
}

#[test]
fn session_messages_reject_duplicate_keys_and_positional_protocol() {
    // `{"type": "session.heartbeat", "body": {"seq": 1, "seq": 1}}`
    let duplicate = decode_hex(
        "82a474797065b173657373696f6e2e686561727462656174a4626f647982a373657101a373657101",
    );
    let error = decode_message(&duplicate).expect_err("duplicate seq must be rejected");
    match error {
        MessageError::DuplicateKey { path, key } => {
            assert_eq!(path, "session.heartbeat.body");
            assert_eq!(key, "seq");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // `{"type": "session.ready", "body": {"protocol": [1, 1], "capabilities": {}}}`
    let positional_protocol = decode_hex(
        "82a474797065ad73657373696f6e2e7265616479a4626f647982a870726f746f636f6c920101ac6361706162696c697469657380",
    );
    let error = decode_message(&positional_protocol).expect_err("positional protocol must fail");
    assert!(
        matches!(
            error,
            MessageError::InvalidShape {
                path: "session.ready.protocol",
                expected: "map"
            }
        ),
        "unexpected error: {error:?}"
    );
}

#[test]
fn session_messages_ignore_unknown_optional_fields() {
    #[derive(serde::Serialize)]
    struct Proto {
        major: u16,
        minor: u16,
    }
    #[derive(serde::Serialize)]
    struct ReadyBody {
        protocol: Proto,
        capabilities: BTreeMap<String, u32>,
        future: bool,
    }
    #[derive(serde::Serialize)]
    struct Envelope<T> {
        #[serde(rename = "type")]
        kind: String,
        body: T,
    }
    #[derive(serde::Serialize)]
    struct HeartbeatBody {
        seq: u64,
        future: bool,
    }

    let ready_payload = rmp_serde::to_vec_named(&Envelope {
        kind: "session.ready".to_string(),
        body: ReadyBody {
            protocol: Proto { major: 1, minor: 1 },
            capabilities: BTreeMap::from([("tcp".to_string(), 2)]),
            future: true,
        },
    })
    .expect("encode ready with unknown field");
    let message = decode_message(&ready_payload).expect("unknown fields are ignored");
    assert_eq!(
        message,
        NodeMessage::SessionReady(SessionReady {
            protocol: ProtocolVersion::new(1, 1),
            capabilities: BTreeMap::from([("tcp".to_string(), 2)]),
        })
    );
    let reencoded = encode_message(&message).expect("re-encode ready");
    assert!(
        reencoded.len() < ready_payload.len(),
        "unknown fields are dropped on canonical re-encode"
    );

    let heartbeat_payload = rmp_serde::to_vec_named(&Envelope {
        kind: "session.heartbeat".to_string(),
        body: HeartbeatBody {
            seq: 1,
            future: true,
        },
    })
    .expect("encode heartbeat with unknown field");
    let message = decode_message(&heartbeat_payload).expect("unknown fields are ignored");
    assert_eq!(
        message,
        NodeMessage::SessionHeartbeat(SessionHeartbeat { seq: 1 })
    );
}

#[test]
fn legacy_1_1_samples_stay_compatible_at_the_1_0_codec_boundary() {
    // Old invoke sample: the 1.0 codec ignores the 1.1 grant_id field and
    // re-encodes without it; this is compatibility coverage only (CAB-014 owns
    // 1.1 grant_id binding and admission).
    let frame = decode_hex(sample!("service_invoke_v1_1.frame.hex"));
    let payload = single_frame(&frame);
    let message = decode_message(&payload).expect("old codec decodes invoke sample");
    let NodeMessage::ServiceInvoke(ServiceInvoke { service_path }) = &message else {
        panic!("expected service.invoke");
    };
    assert_eq!(service_path, "/v1/chat/completions");
    let reencoded = encode_message(&message).expect("re-encode invoke");
    assert_ne!(reencoded, payload, "1.0 codec drops unknown grant_id");

    // 1.1 call reply samples stay unimplemented until CAB-014.
    for name in [
        "service_accept.frame.hex",
        "service_reject.frame.hex",
        "reject_service_reject_unknown_code.frame.hex",
    ] {
        let fixture = match name {
            "service_accept.frame.hex" => sample!("service_accept.frame.hex"),
            "service_reject.frame.hex" => sample!("service_reject.frame.hex"),
            _ => sample!("reject_service_reject_unknown_code.frame.hex"),
        };
        let payload = single_frame(&decode_hex(fixture));
        let error = decode_message(&payload).expect_err("call replies belong to CAB-014");
        assert!(
            matches!(&error, MessageError::UnknownMessageType(kind) if kind.starts_with("service.")),
            "{name}: unexpected error: {error:?}"
        );
    }

    // 1.1 revocation message stays unimplemented until CAB-015.
    let payload = single_frame(&decode_hex(sample!("relation_revoke.frame.hex")));
    let error = decode_message(&payload).expect_err("relation.revoke belongs to CAB-015");
    assert!(matches!(
        error,
        MessageError::UnknownMessageType(ref kind) if kind == "relation.revoke"
    ));
}
