//! Enrollment control message sample tests for protocol 1.0 with the explicit
//! enrollment outer envelope and strict known-field validation.

use nexcab_protocol::enrollment::{
    ENROLLMENT_PROTOCOL_VERSION, EnrollmentCodecError, EnrollmentMessage, EnrollmentState,
    decode_enrollment_message, encode_enrollment_message,
};
use nexcab_protocol::framing::{NodeFrameDecoder, encode_frame};
use nexcab_protocol::message::decode_message;
use nexcab_protocol::version::ProtocolVersion;

macro_rules! sample {
    ($name:literal) => {
        include_str!(concat!("../../../docs/protocols/samples/", $name))
    };
}

fn frame_bytes(name: &str) -> Vec<u8> {
    let text: &str = match name {
        "enroll_request.frame.hex" => sample!("enroll_request.frame.hex"),
        "enroll_response.frame.hex" => sample!("enroll_response.frame.hex"),
        "enroll_confirm.frame.hex" => sample!("enroll_confirm.frame.hex"),
        "enroll_committed.frame.hex" => sample!("enroll_committed.frame.hex"),
        "enroll_recover.frame.hex" => sample!("enroll_recover.frame.hex"),
        "enroll_status.frame.hex" => sample!("enroll_status.frame.hex"),
        "enroll_error.frame.hex" => sample!("enroll_error.frame.hex"),
        "enroll_request_v1_1_known.frame.hex" => sample!("enroll_request_v1_1_known.frame.hex"),
        "enroll_status_pending_empty.frame.hex" => sample!("enroll_status_pending_empty.frame.hex"),
        "enroll_status_expired_empty.frame.hex" => sample!("enroll_status_expired_empty.frame.hex"),
        "enroll_committed_mixed_terminal.frame.hex" => {
            sample!("enroll_committed_mixed_terminal.frame.hex")
        }
        "reject_enroll_bad_version.frame.hex" => sample!("reject_enroll_bad_version.frame.hex"),
        "reject_enroll_major_zero.frame.hex" => sample!("reject_enroll_major_zero.frame.hex"),
        "reject_enroll_mutual_no_offer.frame.hex" => {
            sample!("reject_enroll_mutual_no_offer.frame.hex")
        }
        "reject_enroll_confirm_duplicate_grant.frame.hex" => {
            sample!("reject_enroll_confirm_duplicate_grant.frame.hex")
        }
        "reject_enroll_bad_grant_id.frame.hex" => sample!("reject_enroll_bad_grant_id.frame.hex"),
        "reject_enroll_unknown_error_code.frame.hex" => {
            sample!("reject_enroll_unknown_error_code.frame.hex")
        }
        "reject_enroll_unknown_type.frame.hex" => sample!("reject_enroll_unknown_type.frame.hex"),
        "reject_enroll_positional_envelope.frame.hex" => {
            sample!("reject_enroll_positional_envelope.frame.hex")
        }
        "reject_enroll_body_array.frame.hex" => sample!("reject_enroll_body_array.frame.hex"),
        "reject_enroll_wrong_envelope.frame.hex" => {
            sample!("reject_enroll_wrong_envelope.frame.hex")
        }
        "reject_enroll_unknown_field.frame.hex" => {
            sample!("reject_enroll_unknown_field.frame.hex")
        }
        "reject_enroll_status_empty_committed.frame.hex" => {
            sample!("reject_enroll_status_empty_committed.frame.hex")
        }
        "reject_enroll_status_mixed.frame.hex" => sample!("reject_enroll_status_mixed.frame.hex"),
        "reject_enroll_status_aggregate_mismatch.frame.hex" => {
            sample!("reject_enroll_status_aggregate_mismatch.frame.hex")
        }
        "reject_enroll_committed_state_mismatch.frame.hex" => {
            sample!("reject_enroll_committed_state_mismatch.frame.hex")
        }
        "reject_enroll_committed_empty.frame.hex" => {
            sample!("reject_enroll_committed_empty.frame.hex")
        }
        "reject_enroll_committed_pending.frame.hex" => {
            sample!("reject_enroll_committed_pending.frame.hex")
        }
        "hello_v1_0.frame.hex" => sample!("hello_v1_0.frame.hex"),
        "legacy_enroll_request.frame.hex" => sample!("legacy_enroll_request.frame.hex"),
        "legacy_enroll_response.frame.hex" => sample!("legacy_enroll_response.frame.hex"),
        "legacy_enroll_confirm.frame.hex" => sample!("legacy_enroll_confirm.frame.hex"),
        "legacy_enroll_committed.frame.hex" => sample!("legacy_enroll_committed.frame.hex"),
        "legacy_enroll_recover.frame.hex" => sample!("legacy_enroll_recover.frame.hex"),
        "legacy_enroll_status.frame.hex" => sample!("legacy_enroll_status.frame.hex"),
        "legacy_enroll_error.frame.hex" => sample!("legacy_enroll_error.frame.hex"),
        "legacy_reject_enroll_bad_version.frame.hex" => {
            sample!("legacy_reject_enroll_bad_version.frame.hex")
        }
        "legacy_reject_enroll_positional_envelope.frame.hex" => {
            sample!("legacy_reject_enroll_positional_envelope.frame.hex")
        }
        other => panic!("unknown sample {other}"),
    };
    let digits: Vec<u8> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    assert!(digits.len().is_multiple_of(2));
    digits
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ascii");
            u8::from_str_radix(pair, 16).expect("hex")
        })
        .collect()
}

fn payload(name: &str) -> Vec<u8> {
    let bytes = frame_bytes(name);
    let mut decoder = NodeFrameDecoder::new();
    let mut frames = decoder.feed(&bytes).expect("frame decodes");
    decoder.finish().expect("frame complete");
    assert_eq!(frames.len(), 1);
    frames.remove(0)
}

#[test]
fn positive_enrollment_samples_roundtrip_byte_identically() {
    for name in [
        "enroll_request.frame.hex",
        "enroll_response.frame.hex",
        "enroll_confirm.frame.hex",
        "enroll_committed.frame.hex",
        "enroll_recover.frame.hex",
        "enroll_status.frame.hex",
        "enroll_error.frame.hex",
        "enroll_request_v1_1_known.frame.hex",
        "enroll_status_pending_empty.frame.hex",
        "enroll_status_expired_empty.frame.hex",
        "enroll_committed_mixed_terminal.frame.hex",
    ] {
        let bytes = payload(name);
        let message = decode_enrollment_message(&bytes)
            .unwrap_or_else(|error| panic!("{name} decode failed: {error}"));
        assert_eq!(message.protocol().major, 1);
        if name == "enroll_request_v1_1_known.frame.hex" {
            assert_eq!(message.protocol(), ProtocolVersion::new(1, 1));
        } else {
            assert_eq!(message.protocol(), ENROLLMENT_PROTOCOL_VERSION);
        }
        let reencoded = encode_enrollment_message(&message).expect("re-encode");
        assert_eq!(reencoded, bytes, "{name} deterministic encoding mismatch");
        let reframed = encode_frame(&reencoded).expect("frame");
        assert_eq!(reframed, frame_bytes(name), "{name} frame mismatch");
    }
}

#[test]
fn negative_enrollment_samples_are_rejected_with_expected_categories() {
    let bad_version = decode_enrollment_message(&payload("reject_enroll_bad_version.frame.hex"))
        .expect_err("2.x enrollment must fail");
    assert!(matches!(
        bad_version,
        EnrollmentCodecError::UnsupportedVersion { version }
            if version == ProtocolVersion::new(2, 0)
    ));
    let major_zero = decode_enrollment_message(&payload("reject_enroll_major_zero.frame.hex"))
        .expect_err("major 0 enrollment must fail");
    assert!(matches!(
        major_zero,
        EnrollmentCodecError::UnsupportedVersion { version }
            if version == ProtocolVersion::new(0, 1)
    ));

    let no_offer = decode_enrollment_message(&payload("reject_enroll_mutual_no_offer.frame.hex"))
        .expect_err("mutual without offer must fail");
    assert!(matches!(no_offer, EnrollmentCodecError::Validation(_)));

    let duplicate =
        decode_enrollment_message(&payload("reject_enroll_confirm_duplicate_grant.frame.hex"))
            .expect_err("duplicate grants must fail");
    assert!(matches!(duplicate, EnrollmentCodecError::Validation(_)));

    let bad_gid = decode_enrollment_message(&payload("reject_enroll_bad_grant_id.frame.hex"))
        .expect_err("bad grant id must fail");
    assert!(matches!(bad_gid, EnrollmentCodecError::Validation(_)));

    let unknown_code =
        decode_enrollment_message(&payload("reject_enroll_unknown_error_code.frame.hex"))
            .expect_err("unknown error code must fail");
    assert!(matches!(unknown_code, EnrollmentCodecError::Decode(_)));

    let unknown_type = decode_enrollment_message(&payload("reject_enroll_unknown_type.frame.hex"))
        .expect_err("unknown type must fail");
    assert!(matches!(
        unknown_type,
        EnrollmentCodecError::UnknownMessageType {
            future_minor: false,
            ..
        }
    ));

    let positional =
        decode_enrollment_message(&payload("reject_enroll_positional_envelope.frame.hex"))
            .expect_err("positional inner envelope must fail");
    assert!(matches!(
        positional,
        EnrollmentCodecError::UnsupportedEnvelope
    ));
    let body_array = decode_enrollment_message(&payload("reject_enroll_body_array.frame.hex"))
        .expect_err("array body must fail");
    assert!(matches!(body_array, EnrollmentCodecError::InvalidShape));

    let wrong_envelope =
        decode_enrollment_message(&payload("reject_enroll_wrong_envelope.frame.hex"))
            .expect_err("node envelope on enrollment channel must fail");
    assert!(matches!(
        wrong_envelope,
        EnrollmentCodecError::UnsupportedEnvelope
    ));

    let unknown_field =
        decode_enrollment_message(&payload("reject_enroll_unknown_field.frame.hex"))
            .expect_err("unknown enrollment field must fail");
    assert!(matches!(
        unknown_field,
        EnrollmentCodecError::UnknownField {
            path: "enroll.request.body",
            key,
            future_minor: true,
        } if key == "future_field"
    ));
}

#[test]
fn enrollment_state_and_aggregate_mismatch_samples_are_rejected() {
    for name in [
        "reject_enroll_status_empty_committed.frame.hex",
        "reject_enroll_status_mixed.frame.hex",
        "reject_enroll_status_aggregate_mismatch.frame.hex",
        "reject_enroll_committed_state_mismatch.frame.hex",
        "reject_enroll_committed_empty.frame.hex",
        "reject_enroll_committed_pending.frame.hex",
    ] {
        let error = decode_enrollment_message(&payload(name))
            .expect_err(&format!("{name} must be rejected"));
        assert!(
            matches!(error, EnrollmentCodecError::Validation(_)),
            "{name} unexpected error: {error:?}"
        );
    }

    // The mixed-terminal committed sample aggregates to committed: one edge
    // committed and one revoked is valid because committed wins priority.
    let decoded = decode_enrollment_message(&payload("enroll_committed_mixed_terminal.frame.hex"))
        .expect("mixed terminal committed is consistent");
    match decoded {
        EnrollmentMessage::Committed(committed) => {
            assert_eq!(committed.state, EnrollmentState::Committed);
            assert_eq!(committed.grants.len(), 2);
            assert_eq!(committed.grants[0].state, EnrollmentState::Committed);
            assert_eq!(committed.grants[1].state, EnrollmentState::Revoked);
        }
        other => panic!("expected committed, got {other:?}"),
    }
}

#[test]
fn legacy_flat_enrollment_frames_are_rejected_at_the_outer_envelope() {
    for name in [
        "legacy_enroll_request.frame.hex",
        "legacy_enroll_response.frame.hex",
        "legacy_enroll_confirm.frame.hex",
        "legacy_enroll_committed.frame.hex",
        "legacy_enroll_recover.frame.hex",
        "legacy_enroll_status.frame.hex",
        "legacy_enroll_error.frame.hex",
        "legacy_reject_enroll_bad_version.frame.hex",
        "legacy_reject_enroll_positional_envelope.frame.hex",
    ] {
        let error = decode_enrollment_message(&payload(name))
            .expect_err("legacy flat enrollment frame must be rejected");
        assert!(
            matches!(error, EnrollmentCodecError::UnsupportedEnvelope),
            "{name} unexpected error: {error:?}"
        );
    }
}

#[test]
fn enrollment_and_node_codecs_stay_isolated() {
    // A node message outer envelope is rejected by the enrollment codec.
    let node_payload = payload("hello_v1_0.frame.hex");
    assert_eq!(
        decode_enrollment_message(&node_payload),
        Err(EnrollmentCodecError::UnsupportedEnvelope)
    );
    // An enrollment outer envelope is rejected by the node message codec.
    let enroll_payload = payload("enroll_request.frame.hex");
    assert!(matches!(
        decode_message(&enroll_payload),
        Err(nexcab_protocol::message::MessageError::UnsupportedEnvelope { .. })
    ));
    assert!(decode_enrollment_message(b"{}").is_err());
    let _: Option<EnrollmentMessage> = None;
}

#[test]
fn mutual_enrollment_grants_must_cover_both_directions() {
    use nexcab_protocol::enrollment::InviteMode;
    use nexcab_protocol::enrollment::{EnrollStatus, EnrollmentMessage, GrantResult};
    let a = "a".repeat(64);
    let b = "b".repeat(64);
    let same_direction = EnrollStatus {
        protocol: ENROLLMENT_PROTOCOL_VERSION,
        operation_id: "op".to_owned(),
        mode: InviteMode::Mutual,
        state: EnrollmentState::Committed,
        grants: vec![
            GrantResult {
                caller: a.clone(),
                owner: b.clone(),
                grant_id: "1".repeat(64),
                state: EnrollmentState::Committed,
            },
            GrantResult {
                caller: a.clone(),
                owner: b.clone(),
                grant_id: "2".repeat(64),
                state: EnrollmentState::Committed,
            },
        ],
    };
    let rejected = encode_enrollment_message(&EnrollmentMessage::Status(same_direction));
    assert!(
        matches!(rejected, Err(EnrollmentCodecError::Validation(_))),
        "mutual status with both grants in one direction must be rejected: {rejected:?}"
    );
    let reciprocal = EnrollStatus {
        protocol: ENROLLMENT_PROTOCOL_VERSION,
        operation_id: "op".to_owned(),
        mode: InviteMode::Mutual,
        state: EnrollmentState::Committed,
        grants: vec![
            GrantResult {
                caller: a.clone(),
                owner: b.clone(),
                grant_id: "1".repeat(64),
                state: EnrollmentState::Committed,
            },
            GrantResult {
                caller: b.clone(),
                owner: a.clone(),
                grant_id: "2".repeat(64),
                state: EnrollmentState::Committed,
            },
        ],
    };
    assert!(encode_enrollment_message(&EnrollmentMessage::Status(reciprocal)).is_ok());
}
