//! Protocol 1.1 health report codec samples and validation checks.

use nexcab_protocol::node_frame::{NodeFrameDecoder, encode_frame};
use nexcab_protocol::node_message::{
    HealthReport, MessageError, NodeMessage, ServiceHealth, ServiceStatus, ValidationError,
    decode_message, encode_message,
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
fn health_report_v1_1_sample_roundtrips_canonically() {
    let frame = decode_hex(sample!("health_report_v1_1.frame.hex"));
    let payload = single_frame(&frame);
    let message = decode_message(&payload).expect("decode health.report v1.1 sample");
    eprintln!("decoded: {message:?}");
    let NodeMessage::HealthReport(report) = &message else {
        panic!("expected health.report, got {message:?}");
    };
    assert_eq!(report.directory_version, 7);
    assert_eq!(report.report_seq, Some(3));
    assert_eq!(report.grant_id.as_deref(), Some(GRANT_ID));
    assert_eq!(
        report.services,
        vec![
            ServiceHealth {
                entry_id: "ollama-http".to_owned(),
                status: ServiceStatus::Healthy,
            },
            ServiceHealth {
                entry_id: "webui-tcp".to_owned(),
                status: ServiceStatus::Unhealthy,
            },
        ]
    );
    assert_eq!(message.kind(), "health.report");
    let reencoded = encode_message(&message).expect("encode health.report");
    assert_eq!(reencoded, payload);
    assert_eq!(encode_frame(&reencoded).expect("frame"), frame);
}

#[test]
fn health_report_v1_0_sample_stays_decodable_without_new_fields() {
    let frame = decode_hex(sample!("health_report.frame.hex"));
    let payload = single_frame(&frame);
    let message = decode_message(&payload).expect("decode health.report 1.0 sample");
    let NodeMessage::HealthReport(report) = &message else {
        panic!("expected health.report");
    };
    assert_eq!(report.report_seq, None);
    assert_eq!(report.grant_id, None);
    let reencoded = encode_message(&message).expect("encode health.report");
    assert_eq!(reencoded, payload);
}

#[test]
fn health_report_rejects_zero_seq_and_bad_grant() {
    let zero_seq = HealthReport {
        node_id: "a3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567".to_owned(),
        directory_version: 7,
        services: Vec::new(),
        report_seq: Some(0),
        grant_id: Some(GRANT_ID.to_owned()),
    };
    let error = encode_message(&NodeMessage::HealthReport(zero_seq))
        .expect_err("zero report_seq must be rejected");
    assert!(
        matches!(
            error,
            MessageError::Validate(ValidationError::InvalidReportSeq)
        ),
        "unexpected error: {error:?}"
    );

    let bad_grant = HealthReport {
        node_id: "a3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567".to_owned(),
        directory_version: 7,
        services: Vec::new(),
        report_seq: Some(1),
        grant_id: Some("abcd".to_owned()),
    };
    let error = encode_message(&NodeMessage::HealthReport(bad_grant))
        .expect_err("short grant_id must be rejected");
    assert!(
        matches!(
            error,
            MessageError::Validate(ValidationError::InvalidGrantId { field: "grant_id" })
        ),
        "unexpected error: {error:?}"
    );
}
