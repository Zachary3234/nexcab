//! Session handshake, heartbeat, and revocation codec samples for protocol 1.0
//! with the explicit node outer envelope.

use std::collections::BTreeMap;

use nexcab_protocol::framing::{NodeFrameDecoder, encode_frame};
use nexcab_protocol::message::{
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
    let capabilities = BTreeMap::from([
        ("tcp".to_string(), 1),
        ("tcp.complete".to_string(), 1),
        ("websocket".to_string(), 1),
    ]);
    let expected = NodeMessage::SessionReady(SessionReady {
        protocol: ProtocolVersion::new(1, 0),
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
fn session_ready_accepts_protocol_1_0_and_rejects_other_majors() {
    let ready_1_0 = NodeMessage::SessionReady(SessionReady {
        protocol: ProtocolVersion::new(1, 0),
        capabilities: BTreeMap::new(),
    });
    let encoded = encode_message(&ready_1_0).expect("encoding ready with 1.0 succeeds");
    assert_eq!(
        decode_message(&encoded).expect("decoding ready 1.0"),
        ready_1_0
    );

    let frame = decode_hex(sample!("reject_session_ready_protocol_2_0.frame.hex"));
    let payload = single_frame(&frame);
    let error = decode_message(&payload).expect_err("ready with 2.0 must be rejected");
    match error {
        MessageError::Validate(ValidationError::UnsupportedProtocolVersion { version }) => {
            assert_eq!(version, ProtocolVersion::new(2, 0));
        }
        other => panic!("unexpected error: {other:?}"),
    }
    let encode_error = encode_message(&NodeMessage::SessionReady(SessionReady {
        protocol: ProtocolVersion::new(2, 0),
        capabilities: BTreeMap::new(),
    }))
    .expect_err("encoding ready with 2.0 must fail");
    assert!(matches!(
        encode_error,
        MessageError::Validate(ValidationError::UnsupportedProtocolVersion { .. })
    ));
}

#[test]
fn legacy_flat_session_frames_are_rejected_at_the_outer_envelope() {
    for (name, text) in [
        (
            "legacy_session_ready.frame.hex",
            sample!("legacy_session_ready.frame.hex"),
        ),
        (
            "legacy_reject_session_ready_protocol_1_0.frame.hex",
            sample!("legacy_reject_session_ready_protocol_1_0.frame.hex"),
        ),
        (
            "legacy_session_heartbeat.frame.hex",
            sample!("legacy_session_heartbeat.frame.hex"),
        ),
    ] {
        let frame = decode_hex(text);
        let payload = single_frame(&frame);
        assert!(
            matches!(
                decode_message(&payload),
                Err(MessageError::UnsupportedEnvelope { .. })
            ),
            "legacy sample {name} must fail at the outer envelope"
        );
    }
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
    // Outer node envelope wrapping `{"type": "session.ready", "body": []}`.
    let ready_payload = decode_hex(
        "82a8656e76656c6f7065ae6e65786361622e6e6f64652e7631a76d65737361676582a474797065ad73657373696f6e2e7265616479a4626f647990",
    );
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

    // Outer node envelope wrapping `{"type": "session.heartbeat", "body": []}`.
    let heartbeat_payload = decode_hex(
        "82a8656e76656c6f7065ae6e65786361622e6e6f64652e7631a76d65737361676582a474797065b173657373696f6e2e686561727462656174a4626f647990",
    );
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
    // Outer node envelope wrapping `{"type": "session.heartbeat", "body": {"seq": 1, "seq": 1}}`.
    let duplicate = decode_hex(
        "82a8656e76656c6f7065ae6e65786361622e6e6f64652e7631a76d65737361676582a474797065b173657373696f6e2e686561727462656174a4626f647982a373657101a373657101",
    );
    let error = decode_message(&duplicate).expect_err("duplicate seq must be rejected");
    match error {
        MessageError::DuplicateKey { path, key } => {
            assert_eq!(path, "session.heartbeat.body");
            assert_eq!(key, "seq");
        }
        other => panic!("unexpected error: {other:?}"),
    }

    // Outer node envelope wrapping `{"type": "session.ready", "body": {"protocol": [1, 1], "capabilities": {}}}`.
    let positional_protocol = decode_hex(
        "82a8656e76656c6f7065ae6e65786361622e6e6f64652e7631a76d65737361676582a474797065ad73657373696f6e2e7265616479a4626f647982a870726f746f636f6c920101ac6361706162696c697469657380",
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
    #[derive(serde::Serialize)]
    struct Outer {
        envelope: &'static str,
        message: Envelope<ReadyBody>,
    }
    #[derive(serde::Serialize)]
    struct OuterHeartbeat {
        envelope: &'static str,
        message: Envelope<HeartbeatBody>,
    }

    let ready_payload = rmp_serde::to_vec_named(&Outer {
        envelope: nexcab_protocol::message::NODE_ENVELOPE,
        message: Envelope {
            kind: "session.ready".to_string(),
            body: ReadyBody {
                protocol: Proto { major: 1, minor: 0 },
                capabilities: BTreeMap::from([("tcp".to_string(), 1)]),
                future: true,
            },
        },
    })
    .expect("encode ready with unknown field");
    let message = decode_message(&ready_payload).expect("unknown fields are ignored");
    assert_eq!(
        message,
        NodeMessage::SessionReady(SessionReady {
            protocol: ProtocolVersion::new(1, 0),
            capabilities: BTreeMap::from([("tcp".to_string(), 1)]),
        })
    );
    let reencoded = encode_message(&message).expect("re-encode ready");
    assert!(
        reencoded.len() < ready_payload.len(),
        "unknown fields are dropped on canonical re-encode"
    );

    let heartbeat_payload = rmp_serde::to_vec_named(&OuterHeartbeat {
        envelope: nexcab_protocol::message::NODE_ENVELOPE,
        message: Envelope {
            kind: "session.heartbeat".to_string(),
            body: HeartbeatBody {
                seq: 1,
                future: true,
            },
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
    // The grant invoke sample preserves grant_id on re-encode; the base
    // sample without grant_id remains canonical in the codec test.
    let frame = decode_hex(sample!("service_invoke_v1_1.frame.hex"));
    let payload = single_frame(&frame);
    let message = decode_message(&payload).expect("codec decodes invoke sample");
    let NodeMessage::ServiceInvoke(ServiceInvoke {
        service_path,
        grant_id,
        ..
    }) = &message
    else {
        panic!("expected service.invoke");
    };
    assert_eq!(service_path, "/v1/chat/completions");
    assert!(grant_id.is_some());
    let reencoded = encode_message(&message).expect("re-encode invoke");
    assert_eq!(reencoded, payload, "codec preserves grant_id");
}

#[test]
fn relation_revoke_samples_validate_and_roundtrip() {
    let sender = "b4e9d3e20123456789abcdef0123456789abcdef0123456789abcdef01234567";
    let owner = "a3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567";
    let first_grant = "c7d8e9f00123456789abcdef0123456789abcdef0123456789abcdef01234567";
    let second_grant = "d8e9f0a10123456789abcdef0123456789abcdef0123456789abcdef01234567";

    let payload = single_frame(&decode_hex(sample!("relation_revoke.frame.hex")));
    let message = decode_message(&payload).expect("relation.revoke decodes");
    let NodeMessage::RelationRevoke(revoke) = &message else {
        panic!("expected relation.revoke");
    };
    assert_eq!(revoke.node_id, sender);
    assert_eq!(revoke.grants.len(), 1);
    assert_eq!(revoke.grants[0].caller, sender);
    assert_eq!(revoke.grants[0].owner, owner);
    assert_eq!(revoke.grants[0].grant_id, first_grant);
    let reencoded = encode_message(&message).expect("re-encode revoke");
    assert_eq!(reencoded, payload, "relation.revoke roundtrips canonically");

    let payload = single_frame(&decode_hex(sample!("relation_revoke_dual.frame.hex")));
    let message = decode_message(&payload).expect("dual relation.revoke decodes");
    let NodeMessage::RelationRevoke(revoke) = &message else {
        panic!("expected relation.revoke");
    };
    assert_eq!(revoke.grants.len(), 2);
    assert_eq!(revoke.grants[0].caller, sender);
    assert_eq!(revoke.grants[0].owner, owner);
    assert_eq!(revoke.grants[0].grant_id, first_grant);
    assert_eq!(revoke.grants[1].caller, owner);
    assert_eq!(revoke.grants[1].owner, sender);
    assert_eq!(revoke.grants[1].grant_id, second_grant);
    let reencoded = encode_message(&message).expect("re-encode dual revoke");
    assert_eq!(
        reencoded, payload,
        "dual relation.revoke roundtrips canonically"
    );

    let missing = single_frame(&decode_hex(sample!(
        "reject_relation_revoke_missing_grants.frame.hex"
    )));
    let error = decode_message(&missing).expect_err("missing grants must be rejected");
    assert!(
        matches!(error, MessageError::InvalidShape { .. }),
        "missing grants error: {error:?}"
    );
    let empty = single_frame(&decode_hex(sample!(
        "reject_relation_revoke_empty_grants.frame.hex"
    )));
    let error = decode_message(&empty).expect_err("empty grants must be rejected");
    assert!(
        matches!(error, MessageError::InvalidShape { .. }),
        "empty grants error: {error:?}"
    );
}

#[test]
fn relation_revoke_validation_rejects_bad_identity_and_empty_or_bad_grants() {
    use nexcab_protocol::enrollment::GrantRef;
    use nexcab_protocol::message::RelationRevoke;

    let sender = "b".repeat(64);
    let owner = "a".repeat(64);
    let grant = "c".repeat(64);
    let valid = NodeMessage::RelationRevoke(RelationRevoke {
        node_id: sender.clone(),
        grants: vec![GrantRef {
            caller: sender.clone(),
            owner: owner.clone(),
            grant_id: grant.clone(),
        }],
    });
    assert!(valid.validate().is_ok());

    let empty = NodeMessage::RelationRevoke(RelationRevoke {
        node_id: sender.clone(),
        grants: Vec::new(),
    });
    assert!(matches!(
        empty.validate(),
        Err(ValidationError::EmptyRevokeGrants)
    ));

    let upper = NodeMessage::RelationRevoke(RelationRevoke {
        node_id: "B".repeat(64),
        grants: vec![GrantRef {
            caller: sender.clone(),
            owner: owner.clone(),
            grant_id: grant.clone(),
        }],
    });
    assert!(upper.validate().is_err());

    let bad_grant = NodeMessage::RelationRevoke(RelationRevoke {
        node_id: sender.clone(),
        grants: vec![GrantRef {
            caller: sender.clone(),
            owner: owner.clone(),
            grant_id: "not-a-grant".to_owned(),
        }],
    });
    assert!(matches!(
        bad_grant.validate(),
        Err(ValidationError::InvalidRevokeGrantField { .. })
    ));
}
