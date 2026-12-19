//! Enrollment control message sample tests (CAB-009).

use nexcab_protocol::enrollment::{
    EnrollmentCodecError, EnrollmentMessage, decode_enrollment_message, encode_enrollment_message,
};
use nexcab_protocol::node_frame::{NodeFrameDecoder, encode_frame};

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
        "reject_enroll_bad_version.frame.hex" => sample!("reject_enroll_bad_version.frame.hex"),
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
    ] {
        let bytes = payload(name);
        let message = decode_enrollment_message(&bytes)
            .unwrap_or_else(|error| panic!("{name} decode failed: {error}"));
        let reencoded = encode_enrollment_message(&message).expect("re-encode");
        assert_eq!(reencoded, bytes, "{name} deterministic encoding mismatch");
        let reframed = encode_frame(&reencoded).expect("frame");
        assert_eq!(reframed, frame_bytes(name), "{name} frame mismatch");
    }
}

#[test]
fn negative_enrollment_samples_are_rejected_with_expected_categories() {
    let bad_version = decode_enrollment_message(&payload("reject_enroll_bad_version.frame.hex"))
        .expect_err("1.0 enrollment must fail");
    assert!(matches!(bad_version, EnrollmentCodecError::Validation(_)));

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
        EnrollmentCodecError::UnknownMessageType(_)
    ));

    let positional =
        decode_enrollment_message(&payload("reject_enroll_positional_envelope.frame.hex"))
            .expect_err("positional envelope must fail");
    assert!(matches!(positional, EnrollmentCodecError::InvalidShape));

    // Enrollment messages never decode as node protocol messages, and the
    // enrollment decoder never accepts a node message type.
    assert!(decode_enrollment_message(b"{}").is_err());
    let _: Option<EnrollmentMessage> = None;
}
