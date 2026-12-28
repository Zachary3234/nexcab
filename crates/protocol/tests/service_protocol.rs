//! Service invocation codec samples and validation checks for protocol 1.0.

use nexcab_protocol::framing::{NodeFrameDecoder, encode_frame};
use nexcab_protocol::message::{
    MessageError, NodeMessage, ServiceAccept, ServiceInvoke, ServiceReject, ServiceRejectCode,
    ValidationError, decode_message, encode_message,
};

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

const GRANT_ID: &str = "c7d8e9f00123456789abcdef0123456789abcdef0123456789abcdef01234567";

#[test]
fn service_invoke_v1_0_sample_roundtrips_without_grant_id() {
    let frame = decode_hex(sample!("service_invoke.frame.hex"));
    let payload = single_frame(&frame);
    let message = decode_message(&payload).expect("decode service.invoke sample");
    let NodeMessage::ServiceInvoke(invoke) = &message else {
        panic!("expected service.invoke, got {message:?}");
    };
    assert_eq!(invoke.service_path, "/v1/chat/completions");
    assert_eq!(invoke.grant_id, None);
    assert_eq!(message.kind(), "service.invoke");
    let reencoded = encode_message(&message).expect("encode service.invoke");
    assert_eq!(reencoded, payload);
    assert_eq!(encode_frame(&reencoded).expect("frame"), frame);
}

#[test]
fn service_invoke_v1_1_sample_roundtrips_canonically() {
    let frame = decode_hex(sample!("service_invoke_v1_1.frame.hex"));
    let payload = single_frame(&frame);
    let message = decode_message(&payload).expect("decode service.invoke grant sample");
    let NodeMessage::ServiceInvoke(invoke) = &message else {
        panic!("expected service.invoke, got {message:?}");
    };
    assert_eq!(invoke.service_path, "/v1/chat/completions");
    assert_eq!(invoke.grant_id.as_deref(), Some(GRANT_ID));
    let reencoded = encode_message(&message).expect("encode service.invoke grant sample");
    assert_eq!(reencoded, payload);
    assert_eq!(encode_frame(&reencoded).expect("frame"), frame);
}

#[test]
fn service_accept_sample_roundtrips_canonically() {
    let frame = decode_hex(sample!("service_accept.frame.hex"));
    let payload = single_frame(&frame);
    let message = decode_message(&payload).expect("decode service.accept sample");
    assert_eq!(
        message,
        NodeMessage::ServiceAccept(ServiceAccept { upgrade: None })
    );
    assert_eq!(message.kind(), "service.accept");
    let reencoded = encode_message(&message).expect("encode service.accept");
    assert_eq!(reencoded, payload);
    assert_eq!(encode_frame(&reencoded).expect("frame"), frame);
}

#[test]
fn service_reject_sample_roundtrips_canonically() {
    let frame = decode_hex(sample!("service_reject.frame.hex"));
    let payload = single_frame(&frame);
    let message = decode_message(&payload).expect("decode service.reject sample");
    assert_eq!(
        message,
        NodeMessage::ServiceReject(ServiceReject {
            code: ServiceRejectCode::Unauthorized,
        })
    );
    assert_eq!(message.kind(), "service.reject");
    let reencoded = encode_message(&message).expect("encode service.reject");
    assert_eq!(reencoded, payload);
    assert_eq!(encode_frame(&reencoded).expect("frame"), frame);
}

#[test]
fn service_reject_unknown_code_is_rejected() {
    let frame = decode_hex(sample!("reject_service_reject_unknown_code.frame.hex"));
    let payload = single_frame(&frame);
    let error = decode_message(&payload).expect_err("unknown reject code must be rejected");
    assert!(
        matches!(error, MessageError::Decode(_)),
        "expected decode error, got {error:?}"
    );
}

#[test]
fn service_invoke_invalid_grant_id_is_rejected() {
    let message = NodeMessage::ServiceInvoke(ServiceInvoke {
        service_path: "/v1".to_owned(),
        grant_id: Some("abcd".to_owned()),
        upgrade: None,
    });
    let error = encode_message(&message).expect_err("short grant id must be rejected");
    assert!(
        matches!(
            error,
            MessageError::Validate(ValidationError::InvalidGrantId { field: "grant_id" })
        ),
        "unexpected error: {error:?}"
    );
}

#[test]
fn service_invoke_empty_service_path_is_rejected() {
    let message = NodeMessage::ServiceInvoke(ServiceInvoke {
        service_path: String::new(),
        grant_id: Some(GRANT_ID.to_owned()),
        upgrade: None,
    });
    let error = encode_message(&message).expect_err("empty service path must be rejected");
    assert!(
        matches!(
            error,
            MessageError::Validate(ValidationError::InvalidServicePath)
        ),
        "unexpected error: {error:?}"
    );
}

#[test]
fn every_service_reject_code_roundtrips() {
    for code in [
        ServiceRejectCode::Unauthorized,
        ServiceRejectCode::NotFound,
        ServiceRejectCode::Unavailable,
        ServiceRejectCode::Overloaded,
        ServiceRejectCode::UpstreamFailure,
        ServiceRejectCode::ProtocolError,
        ServiceRejectCode::Deadline,
        ServiceRejectCode::NotImplemented,
    ] {
        let message = NodeMessage::ServiceReject(ServiceReject { code });
        let payload = encode_message(&message).expect("encode service.reject");
        let decoded = decode_message(&payload).expect("decode service.reject");
        assert_eq!(decoded, message);
    }
}

/// The P5 WebSocket addition is additive: the existing seven codes keep
/// their canonical wire names and the new code maps to `not_implemented`.
#[test]
fn service_reject_code_wire_names_are_stable() {
    assert_eq!(ServiceRejectCode::Unauthorized.as_str(), "unauthorized");
    assert_eq!(ServiceRejectCode::NotFound.as_str(), "not_found");
    assert_eq!(ServiceRejectCode::Unavailable.as_str(), "unavailable");
    assert_eq!(ServiceRejectCode::Overloaded.as_str(), "overloaded");
    assert_eq!(
        ServiceRejectCode::UpstreamFailure.as_str(),
        "upstream_failure"
    );
    assert_eq!(ServiceRejectCode::ProtocolError.as_str(), "protocol_error");
    assert_eq!(ServiceRejectCode::Deadline.as_str(), "deadline");
    assert_eq!(
        ServiceRejectCode::NotImplemented.as_str(),
        "not_implemented"
    );
}
