//! Directory sync/update codec samples and grant binding checks for protocol 1.0.

use nexcab_protocol::framing::{NodeFrameDecoder, encode_frame};
use nexcab_protocol::message::{
    DirectoryEntry, DirectorySync, DirectoryUpdate, EndpointType, MessageError, NodeMessage,
    ServiceStatus, ServiceSummary, ValidationError, decode_message, encode_message,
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
const SOURCE_NODE_ID: &str = "a3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567";

#[test]
fn directory_sync_v1_1_sample_roundtrips_canonically() {
    let frame = decode_hex(sample!("directory_sync_v1_1.frame.hex"));
    let payload = single_frame(&frame);
    let message = decode_message(&payload).expect("decode directory.sync grant sample");
    let expected = NodeMessage::DirectorySync(DirectorySync {
        grant_id: Some(GRANT_ID.to_owned()),
    });
    assert_eq!(message, expected);
    assert_eq!(message.kind(), "directory.sync");
    let reencoded = encode_message(&message).expect("encode directory.sync");
    assert_eq!(reencoded, payload);
    assert_eq!(encode_frame(&reencoded).expect("frame"), frame);
}

#[test]
fn directory_update_v1_1_sample_roundtrips_canonically() {
    let frame = decode_hex(sample!("directory_update_v1_1.frame.hex"));
    let payload = single_frame(&frame);
    let message = decode_message(&payload).expect("decode directory.update grant sample");
    let expected = NodeMessage::DirectoryUpdate(DirectoryUpdate {
        node_id: SOURCE_NODE_ID.to_owned(),
        node_name: "gpu-01".to_owned(),
        version: 7,
        grant_id: Some(GRANT_ID.to_owned()),
        entries: vec![
            DirectoryEntry {
                service: ServiceSummary {
                    entry_id: "ollama-http".to_owned(),
                    name: "ollama".to_owned(),
                    endpoint_type: EndpointType::HttpPath,
                    endpoint: Some("/ollama/".to_owned()),
                    group_id: "gpu".to_owned(),
                    group_name: "GPU services".to_owned(),
                },
                status: ServiceStatus::Healthy,
                last_updated: 1_734_000_000,
            },
            DirectoryEntry {
                service: ServiceSummary {
                    entry_id: "webui-tcp".to_owned(),
                    name: "webui".to_owned(),
                    endpoint_type: EndpointType::TcpPort,
                    endpoint: None,
                    group_id: "gpu".to_owned(),
                    group_name: "GPU services".to_owned(),
                },
                status: ServiceStatus::Unknown,
                last_updated: 1_734_000_005,
            },
        ],
    });
    assert_eq!(message, expected);
    let reencoded = encode_message(&message).expect("encode directory.update");
    assert_eq!(reencoded, payload);
    assert_eq!(encode_frame(&reencoded).expect("frame"), frame);
}

#[test]
fn directory_sync_bad_grant_id_sample_is_rejected_by_validation() {
    let frame = decode_hex(sample!("reject_directory_sync_bad_grant_id.frame.hex"));
    let payload = single_frame(&frame);
    let error = decode_message(&payload).expect_err("short grant_id must be rejected");
    assert!(
        matches!(
            error,
            MessageError::Validate(ValidationError::InvalidGrantId { field: "grant_id" })
        ),
        "unexpected error: {error:?}"
    );
    let encoded = encode_message(&NodeMessage::DirectorySync(DirectorySync {
        grant_id: Some("abcd".to_owned()),
    }))
    .expect_err("encoding invalid grant_id must fail");
    assert!(matches!(
        encoded,
        MessageError::Validate(ValidationError::InvalidGrantId { field: "grant_id" })
    ));
}

#[test]
fn directory_update_rejects_invalid_grant_id_and_keeps_1_0_optional() {
    let base = DirectoryUpdate {
        node_id: SOURCE_NODE_ID.to_owned(),
        node_name: "gpu-01".to_owned(),
        version: 1,
        grant_id: None,
        entries: Vec::new(),
    };
    // 1.0 compatibility: absent grant_id encodes without the key.
    let encoded = encode_message(&NodeMessage::DirectoryUpdate(base.clone())).expect("encode 1.0");
    let decoded = decode_message(&encoded).expect("decode 1.0");
    assert_eq!(decoded, NodeMessage::DirectoryUpdate(base.clone()));

    let mut bad = base.clone();
    bad.grant_id = Some("zz".repeat(32));
    assert!(matches!(
        encode_message(&NodeMessage::DirectoryUpdate(bad)),
        Err(MessageError::Validate(ValidationError::InvalidGrantId {
            field: "grant_id"
        }))
    ));

    let mut uppercase = base.clone();
    uppercase.grant_id = Some(GRANT_ID.to_uppercase());
    assert!(matches!(
        encode_message(&NodeMessage::DirectoryUpdate(uppercase)),
        Err(MessageError::Validate(ValidationError::InvalidGrantId {
            field: "grant_id"
        }))
    ));

    let mut valid = base;
    valid.grant_id = Some(GRANT_ID.to_owned());
    let encoded =
        encode_message(&NodeMessage::DirectoryUpdate(valid.clone())).expect("encode grant sample");
    assert_eq!(
        decode_message(&encoded).expect("decode grant sample"),
        NodeMessage::DirectoryUpdate(valid)
    );
}
