//! Automated acceptance tests for the node protocol baseline.
//!
//! Samples live under `docs/protocols/samples/` and are loaded at compile time
//! so the documented fixtures, the frame codec, message codec, and version
//! negotiation stay in sync.

use std::collections::BTreeMap;
use std::io::{self, Cursor, Read};

use nexcab_protocol::framing::{
    MAX_NODE_FRAME_BYTES, NODE_FRAME_HEADER_BYTES, NodeFrameDecoder, NodeFrameError, encode_frame,
    read_frame, write_frame,
};
use nexcab_protocol::message::{
    DirectoryEntry, DirectorySync, DirectoryUpdate, EndpointType, HealthReport, Hello,
    MessageError, NodeMessage, ServiceHealth, ServiceInvoke, ServiceStatus, ServiceSummary,
    UnlinkNotify, ValidationError, decode_message, encode_message,
};
use nexcab_protocol::version::{
    CapabilityError, CapabilityMap, ProtocolVersion, VersionError, negotiate_capabilities,
};

const SAMPLE_NODE_ID: &str = "a3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567";
const PEER_NODE_ID: &str = "b4e9d3e20123456789abcdef0123456789abcdef0123456789abcdef01234567";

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
    assert!(
        digits.len().is_multiple_of(2),
        "hex fixture has an odd number of digits"
    );
    digits
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("hex fixture must be ASCII");
            u8::from_str_radix(pair, 16).expect("hex fixture must contain valid hex digits")
        })
        .collect()
}

fn sample_bytes(name: &str) -> Vec<u8> {
    match name {
        "hello_v1_0.frame.hex" => decode_hex(sample!("hello_v1_0.frame.hex")),
        "hello_v2_0.frame.hex" => decode_hex(sample!("hello_v2_0.frame.hex")),
        "directory_sync.frame.hex" => decode_hex(sample!("directory_sync.frame.hex")),
        "directory_update.frame.hex" => decode_hex(sample!("directory_update.frame.hex")),
        "service_invoke.frame.hex" => decode_hex(sample!("service_invoke.frame.hex")),
        "health_report.frame.hex" => decode_hex(sample!("health_report.frame.hex")),
        "unlink_notify.frame.hex" => decode_hex(sample!("unlink_notify.frame.hex")),
        "reject_oversized_frame.hex" => decode_hex(sample!("reject_oversized_frame.hex")),
        "reject_empty_frame.hex" => decode_hex(sample!("reject_empty_frame.hex")),
        "reject_truncated_frame.hex" => decode_hex(sample!("reject_truncated_frame.hex")),
        "reject_malformed_msgpack.frame.hex" => {
            decode_hex(sample!("reject_malformed_msgpack.frame.hex"))
        }
        "reject_unknown_type.frame.hex" => decode_hex(sample!("reject_unknown_type.frame.hex")),
        "reject_missing_field.frame.hex" => decode_hex(sample!("reject_missing_field.frame.hex")),
        "reject_trailing_bytes.frame.hex" => decode_hex(sample!("reject_trailing_bytes.frame.hex")),
        "reject_zero_capability_version.frame.hex" => {
            decode_hex(sample!("reject_zero_capability_version.frame.hex"))
        }
        "reject_invalid_endpoint.frame.hex" => {
            decode_hex(sample!("reject_invalid_endpoint.frame.hex"))
        }
        "hello_ipv6.frame.hex" => decode_hex(sample!("hello_ipv6.frame.hex")),
        "hello_unknown_fields.frame.hex" => decode_hex(sample!("hello_unknown_fields.frame.hex")),
        "directory_update_unknown_fields.frame.hex" => {
            decode_hex(sample!("directory_update_unknown_fields.frame.hex"))
        }
        "reject_envelope_array.frame.hex" => decode_hex(sample!("reject_envelope_array.frame.hex")),
        "reject_array_body.frame.hex" => decode_hex(sample!("reject_array_body.frame.hex")),
        "reject_positional_protocol.frame.hex" => {
            decode_hex(sample!("reject_positional_protocol.frame.hex"))
        }
        "reject_positional_service.frame.hex" => {
            decode_hex(sample!("reject_positional_service.frame.hex"))
        }
        "reject_positional_entry.frame.hex" => {
            decode_hex(sample!("reject_positional_entry.frame.hex"))
        }
        "reject_tcp_endpoint_nil.frame.hex" => {
            decode_hex(sample!("reject_tcp_endpoint_nil.frame.hex"))
        }
        "reject_http_endpoint_nil.frame.hex" => {
            decode_hex(sample!("reject_http_endpoint_nil.frame.hex"))
        }
        "reject_invalid_address_hostname.frame.hex" => {
            decode_hex(sample!("reject_invalid_address_hostname.frame.hex"))
        }
        "reject_invalid_address_unbracketed_ipv6.frame.hex" => {
            decode_hex(sample!("reject_invalid_address_unbracketed_ipv6.frame.hex"))
        }
        "reject_invalid_address_zero_port.frame.hex" => {
            decode_hex(sample!("reject_invalid_address_zero_port.frame.hex"))
        }
        "reject_invalid_address_unspecified.frame.hex" => {
            decode_hex(sample!("reject_invalid_address_unspecified.frame.hex"))
        }
        "reject_duplicate_capability_zero_first.frame.hex" => {
            decode_hex(sample!("reject_duplicate_capability_zero_first.frame.hex"))
        }
        "reject_duplicate_capability_zero_last.frame.hex" => {
            decode_hex(sample!("reject_duplicate_capability_zero_last.frame.hex"))
        }
        "reject_duplicate_capability_conflict_1_first.frame.hex" => decode_hex(sample!(
            "reject_duplicate_capability_conflict_1_first.frame.hex"
        )),
        "reject_duplicate_capability_conflict_2_first.frame.hex" => decode_hex(sample!(
            "reject_duplicate_capability_conflict_2_first.frame.hex"
        )),
        "reject_duplicate_protocol_key.frame.hex" => {
            decode_hex(sample!("reject_duplicate_protocol_key.frame.hex"))
        }
        "reject_duplicate_service_key.frame.hex" => {
            decode_hex(sample!("reject_duplicate_service_key.frame.hex"))
        }
        "reject_duplicate_envelope_key.frame.hex" => {
            decode_hex(sample!("reject_duplicate_envelope_key.frame.hex"))
        }
        "reject_outer_missing_envelope.frame.hex" => {
            decode_hex(sample!("reject_outer_missing_envelope.frame.hex"))
        }
        "reject_outer_wrong_envelope.frame.hex" => {
            decode_hex(sample!("reject_outer_wrong_envelope.frame.hex"))
        }
        "reject_outer_extra_key.frame.hex" => {
            decode_hex(sample!("reject_outer_extra_key.frame.hex"))
        }
        "reject_outer_duplicate_key.frame.hex" => {
            decode_hex(sample!("reject_outer_duplicate_key.frame.hex"))
        }
        "reject_outer_array.frame.hex" => decode_hex(sample!("reject_outer_array.frame.hex")),
        "legacy_hello_v1_0.frame.hex" => decode_hex(sample!("legacy_hello_v1_0.frame.hex")),
        "legacy_hello_v1_1.frame.hex" => decode_hex(sample!("legacy_hello_v1_1.frame.hex")),
        "legacy_hello_v1_2_tcp3.frame.hex" => {
            decode_hex(sample!("legacy_hello_v1_2_tcp3.frame.hex"))
        }
        "legacy_hello_v2_0.frame.hex" => decode_hex(sample!("legacy_hello_v2_0.frame.hex")),
        other => panic!("unknown sample fixture: {other}"),
    }
}

fn decode_single_frame(frame: &[u8]) -> Vec<u8> {
    let mut decoder = NodeFrameDecoder::new();
    let mut frames = decoder.feed(frame).expect("frame decodes");
    decoder.finish().expect("frame is complete");
    assert_eq!(frames.len(), 1, "fixture must contain one frame");
    frames.remove(0)
}

fn decode_fixture_message(name: &str) -> NodeMessage {
    decode_message(&decode_single_frame(&sample_bytes(name))).expect("fixture message decodes")
}

fn expected_hello_v1_0() -> Hello {
    Hello {
        node_id: SAMPLE_NODE_ID.to_string(),
        addresses: vec!["192.168.1.10:7040".to_string()],
        protocol: ProtocolVersion::new(1, 0),
        capabilities: capabilities(&[("tcp", &[1]), ("tcp.complete", &[1]), ("websocket", &[1])]),
    }
}

fn expected_directory_update() -> DirectoryUpdate {
    DirectoryUpdate {
        node_id: SAMPLE_NODE_ID.to_string(),
        node_name: "gpu-01".to_string(),
        version: 7,
        grant_id: None,
        entries: vec![
            DirectoryEntry {
                service: ServiceSummary {
                    entry_id: "ollama-http".to_string(),
                    name: "ollama".to_string(),
                    endpoint_type: EndpointType::HttpPath,
                    endpoint: Some("/ollama/".to_string()),
                    group_id: "gpu".to_string(),
                    group_name: "GPU services".to_string(),
                },
                status: ServiceStatus::Healthy,
                last_updated: 1_734_000_000,
            },
            DirectoryEntry {
                service: ServiceSummary {
                    entry_id: "webui-tcp".to_string(),
                    name: "webui".to_string(),
                    endpoint_type: EndpointType::TcpPort,
                    endpoint: None,
                    group_id: "gpu".to_string(),
                    group_name: "GPU services".to_string(),
                },
                status: ServiceStatus::Unknown,
                last_updated: 1_734_000_005,
            },
        ],
    }
}

fn capabilities(entries: &[(&str, &[u32])]) -> CapabilityMap {
    entries
        .iter()
        .map(|(name, versions)| ((*name).to_string(), versions.to_vec()))
        .collect()
}

#[test]
fn segmented_frame_decodes_one_byte_at_a_time() {
    let frame = sample_bytes("hello_v1_0.frame.hex");
    let mut decoder = NodeFrameDecoder::new();
    let mut frames = Vec::new();
    for (index, byte) in frame.iter().enumerate() {
        let produced = decoder.feed(std::slice::from_ref(byte)).expect("feed byte");
        if index + 1 == frame.len() {
            assert_eq!(produced.len(), 1, "frame completes on its last byte");
        } else {
            assert!(produced.is_empty(), "partial frame must not decode early");
        }
        frames.extend(produced);
    }
    decoder.finish().expect("stream ended at frame boundary");
    assert_eq!(frames.len(), 1);
    assert_eq!(
        decode_message(&frames[0]).expect("decode segmented frame"),
        NodeMessage::Hello(expected_hello_v1_0())
    );
}

#[test]
fn consecutive_frames_decode_from_single_and_irregular_chunks() {
    let names = [
        "hello_v1_0.frame.hex",
        "directory_update.frame.hex",
        "health_report.frame.hex",
    ];
    let mut joined = Vec::new();
    for name in names {
        joined.extend_from_slice(&sample_bytes(name));
    }

    let mut whole_decoder = NodeFrameDecoder::new();
    let whole_frames = whole_decoder.feed(&joined).expect("decode joined frames");
    whole_decoder.finish().expect("all frames complete");
    assert_eq!(whole_frames.len(), 3);
    assert_eq!(
        decode_message(&whole_frames[0]).expect("first frame"),
        decode_fixture_message("hello_v1_0.frame.hex")
    );
    assert_eq!(
        decode_message(&whole_frames[1]).expect("second frame"),
        decode_fixture_message("directory_update.frame.hex")
    );
    assert_eq!(
        decode_message(&whole_frames[2]).expect("third frame"),
        decode_fixture_message("health_report.frame.hex")
    );

    let mut chunked_decoder = NodeFrameDecoder::new();
    let mut chunked_frames = Vec::new();
    let mut offset = 0;
    for chunk_size in [3usize, 5, 11, 1, 17, 29, 43] {
        if offset >= joined.len() {
            break;
        }
        let end = (offset + chunk_size).min(joined.len());
        chunked_frames.extend(
            chunked_decoder
                .feed(&joined[offset..end])
                .expect("decode irregular chunk"),
        );
        offset = end;
    }
    if offset < joined.len() {
        chunked_frames.extend(
            chunked_decoder
                .feed(&joined[offset..])
                .expect("decode final chunk"),
        );
    }
    chunked_decoder
        .finish()
        .expect("all chunked frames complete");
    assert_eq!(chunked_frames, whole_frames);
}

#[test]
fn blocking_reader_decodes_split_and_consecutive_frames() {
    struct OneByteAtATime {
        data: Vec<u8>,
        position: usize,
    }

    impl Read for OneByteAtATime {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.position == self.data.len() || buffer.is_empty() {
                return Ok(0);
            }
            buffer[0] = self.data[self.position];
            self.position += 1;
            Ok(1)
        }
    }

    let mut joined = Vec::new();
    for name in ["directory_sync.frame.hex", "service_invoke.frame.hex"] {
        joined.extend_from_slice(&sample_bytes(name));
    }
    let mut reader = OneByteAtATime {
        data: joined.clone(),
        position: 0,
    };
    let first = read_frame(&mut reader)
        .expect("read first blocking frame")
        .expect("first frame present");
    let second = read_frame(&mut reader)
        .expect("read second blocking frame")
        .expect("second frame present");
    assert_eq!(read_frame(&mut reader).expect("clean EOF"), None);
    assert_eq!(
        decode_message(&first).expect("first message"),
        decode_fixture_message("directory_sync.frame.hex")
    );
    assert_eq!(
        decode_message(&second).expect("second message"),
        decode_fixture_message("service_invoke.frame.hex")
    );

    let mut cursor = Cursor::new(joined);
    assert!(read_frame(&mut cursor).expect("first").is_some());
    assert!(read_frame(&mut cursor).expect("second").is_some());
    assert!(read_frame(&mut cursor).expect("eof").is_none());
}

#[test]
fn oversized_frame_is_rejected_before_payload_allocation() {
    let oversized = sample_bytes("reject_oversized_frame.hex");
    assert_eq!(oversized.len(), NODE_FRAME_HEADER_BYTES);
    let declared =
        u32::from_be_bytes([oversized[0], oversized[1], oversized[2], oversized[3]]) as usize;
    assert_eq!(declared, MAX_NODE_FRAME_BYTES + 1);

    let mut decoder = NodeFrameDecoder::new();
    assert!(matches!(
        decoder.feed(&oversized),
        Err(NodeFrameError::FrameTooLarge { length }) if length == MAX_NODE_FRAME_BYTES + 1
    ));
    assert!(
        decoder.finish().is_err(),
        "decoder must stay poisoned after a framing error"
    );
    assert!(matches!(
        decoder.feed(&[0u8]),
        Err(NodeFrameError::FrameTooLarge { .. })
    ));

    let mut cursor = Cursor::new(oversized);
    assert!(matches!(
        read_frame(&mut cursor),
        Err(NodeFrameError::FrameTooLarge { .. })
    ));
    assert_eq!(
        cursor.position() as usize,
        NODE_FRAME_HEADER_BYTES,
        "oversized declaration must be rejected from the header alone"
    );

    let payload = vec![0u8; MAX_NODE_FRAME_BYTES + 1];
    assert!(matches!(
        encode_frame(&payload),
        Err(NodeFrameError::FrameTooLarge { .. })
    ));
    let mut sink = Vec::new();
    assert!(matches!(
        write_frame(&mut sink, &payload),
        Err(NodeFrameError::FrameTooLarge { .. })
    ));
    assert!(sink.is_empty(), "oversized write must emit no bytes");

    let boundary = vec![0u8; MAX_NODE_FRAME_BYTES];
    let encoded = encode_frame(&boundary).expect("maximum size payload is accepted");
    assert_eq!(
        encoded.len(),
        MAX_NODE_FRAME_BYTES + NODE_FRAME_HEADER_BYTES
    );
}

#[test]
fn empty_frame_is_rejected() {
    let empty = sample_bytes("reject_empty_frame.hex");
    let mut decoder = NodeFrameDecoder::new();
    assert!(matches!(
        decoder.feed(&empty),
        Err(NodeFrameError::EmptyPayload)
    ));

    assert!(matches!(
        encode_frame(&[]),
        Err(NodeFrameError::EmptyPayload)
    ));
    let mut sink = Vec::new();
    assert!(matches!(
        write_frame(&mut sink, &[]),
        Err(NodeFrameError::EmptyPayload)
    ));
    assert!(sink.is_empty());
}

#[test]
fn truncated_frame_is_rejected() {
    let truncated = sample_bytes("reject_truncated_frame.hex");
    assert!(!truncated.is_empty());
    let mut decoder = NodeFrameDecoder::new();
    let frames = decoder.feed(&truncated).expect("partial frame buffers");
    assert!(frames.is_empty());
    assert!(matches!(decoder.finish(), Err(NodeFrameError::Truncated)));

    let mut header_only = NodeFrameDecoder::new();
    assert!(
        header_only
            .feed(&truncated[..2])
            .expect("partial header buffers")
            .is_empty()
    );
    assert!(matches!(
        header_only.finish(),
        Err(NodeFrameError::Truncated)
    ));

    let mut cursor = Cursor::new(truncated);
    assert!(matches!(
        read_frame(&mut cursor),
        Err(NodeFrameError::Truncated)
    ));
    let mut empty_cursor = Cursor::new(Vec::<u8>::new());
    assert!(read_frame(&mut empty_cursor).expect("clean EOF").is_none());
}

#[test]
fn malformed_message_payloads_are_rejected() {
    let malformed_payload =
        decode_single_frame(&sample_bytes("reject_malformed_msgpack.frame.hex"));
    assert!(matches!(
        decode_message(&malformed_payload),
        Err(MessageError::Malformed(_))
    ));

    let unknown_type_payload = decode_single_frame(&sample_bytes("reject_unknown_type.frame.hex"));
    assert!(matches!(
        decode_message(&unknown_type_payload),
        Err(MessageError::UnknownMessageType(kind)) if kind == "future.message"
    ));

    let missing_field_payload =
        decode_single_frame(&sample_bytes("reject_missing_field.frame.hex"));
    assert!(matches!(
        decode_message(&missing_field_payload),
        Err(MessageError::Decode(_))
    ));

    let trailing_payload = decode_single_frame(&sample_bytes("reject_trailing_bytes.frame.hex"));
    assert!(matches!(
        decode_message(&trailing_payload),
        Err(MessageError::TrailingBytes { remaining: 1 })
    ));

    let zero_capability =
        decode_single_frame(&sample_bytes("reject_zero_capability_version.frame.hex"));
    assert!(matches!(
        decode_message(&zero_capability),
        Err(MessageError::Validate(ValidationError::Capability(
            CapabilityError::NonPositiveVersion { capability, version: 0 }
        ))) if capability == "tcp"
    ));

    let invalid_endpoint = decode_single_frame(&sample_bytes("reject_invalid_endpoint.frame.hex"));
    assert!(matches!(
        decode_message(&invalid_endpoint),
        Err(MessageError::Validate(ValidationError::UnexpectedTcpEndpoint {
            entry_id
        })) if entry_id == "webui-tcp"
    ));
}

#[test]
fn all_positive_samples_decode_and_reencode_canonically() {
    let expected: Vec<(&str, NodeMessage)> = vec![
        (
            "hello_v1_0.frame.hex",
            NodeMessage::Hello(expected_hello_v1_0()),
        ),
        (
            "hello_v2_0.frame.hex",
            NodeMessage::Hello(Hello {
                node_id: PEER_NODE_ID.to_string(),
                addresses: vec!["192.168.1.30:7040".to_string()],
                protocol: ProtocolVersion::new(2, 0),
                capabilities: CapabilityMap::new(),
            }),
        ),
        (
            "directory_sync.frame.hex",
            NodeMessage::DirectorySync(DirectorySync::default()),
        ),
        (
            "directory_update.frame.hex",
            NodeMessage::DirectoryUpdate(expected_directory_update()),
        ),
        (
            "service_invoke.frame.hex",
            NodeMessage::ServiceInvoke(ServiceInvoke {
                service_path: "/v1/chat/completions".to_string(),
                grant_id: None,
                upgrade: None,
            }),
        ),
        (
            "health_report.frame.hex",
            NodeMessage::HealthReport(HealthReport {
                node_id: SAMPLE_NODE_ID.to_string(),
                directory_version: 7,
                services: vec![
                    ServiceHealth {
                        entry_id: "ollama-http".to_string(),
                        status: ServiceStatus::Healthy,
                    },
                    ServiceHealth {
                        entry_id: "webui-tcp".to_string(),
                        status: ServiceStatus::Unhealthy,
                    },
                ],
                report_seq: None,
                grant_id: None,
            }),
        ),
        (
            "unlink_notify.frame.hex",
            NodeMessage::UnlinkNotify(UnlinkNotify {
                node_id: PEER_NODE_ID.to_string(),
            }),
        ),
    ];
    for (name, message) in expected {
        let frame = sample_bytes(name);
        let payload = decode_single_frame(&frame);
        let decoded = decode_message(&payload).unwrap_or_else(|error| {
            panic!("sample {name} must decode: {error}");
        });
        assert_eq!(decoded, message, "sample {name}");
        assert_eq!(
            decoded.kind(),
            match &message {
                NodeMessage::Hello(_) => "hello",
                NodeMessage::DirectorySync(_) => "directory.sync",
                NodeMessage::DirectoryUpdate(_) => "directory.update",
                NodeMessage::ServiceInvoke(_) => "service.invoke",
                NodeMessage::HealthReport(_) => "health.report",
                NodeMessage::UnlinkNotify(_) => "unlink.notify",
                NodeMessage::SessionReady(_) => "session.ready",
                NodeMessage::SessionHeartbeat(_) => "session.heartbeat",
                NodeMessage::ServiceAccept(_) => "service.accept",
                NodeMessage::ServiceReject(_) => "service.reject",
                NodeMessage::TcpOpen(_) => "tcp.open",
                NodeMessage::TcpAccept(_) => "tcp.accept",
                NodeMessage::TcpReject(_) => "tcp.reject",
                NodeMessage::RelationRevoke(_) => "relation.revoke",
            }
        );
        let reencoded = encode_message(&decoded).expect("re-encode sample");
        assert_eq!(reencoded, payload, "sample {name} payload is canonical");
        assert_eq!(
            encode_frame(&reencoded).expect("frame re-encode"),
            frame,
            "sample {name} frame is canonical"
        );
    }
}

#[test]
fn version_compatibility_table_cases() {
    let cases = [
        (
            ProtocolVersion::new(1, 0),
            ProtocolVersion::new(1, 0),
            Ok(ProtocolVersion::new(1, 0)),
        ),
        (
            ProtocolVersion::new(1, 1),
            ProtocolVersion::new(1, 0),
            Ok(ProtocolVersion::new(1, 0)),
        ),
        (
            ProtocolVersion::new(1, 0),
            ProtocolVersion::new(1, 2),
            Ok(ProtocolVersion::new(1, 0)),
        ),
        (
            ProtocolVersion::new(1, 1),
            ProtocolVersion::new(1, 2),
            Ok(ProtocolVersion::new(1, 1)),
        ),
        (
            ProtocolVersion::new(1, 2),
            ProtocolVersion::new(1, 1),
            Ok(ProtocolVersion::new(1, 1)),
        ),
        (
            ProtocolVersion::new(1, 0),
            ProtocolVersion::new(2, 0),
            Err(VersionError::IncompatibleMajor {
                local: ProtocolVersion::new(1, 0),
                peer: ProtocolVersion::new(2, 0),
            }),
        ),
        (
            ProtocolVersion::new(2, 0),
            ProtocolVersion::new(1, 0),
            Err(VersionError::IncompatibleMajor {
                local: ProtocolVersion::new(2, 0),
                peer: ProtocolVersion::new(1, 0),
            }),
        ),
        (
            ProtocolVersion::new(0, 1),
            ProtocolVersion::new(1, 0),
            Err(VersionError::InvalidMajor {
                version: ProtocolVersion::new(0, 1),
            }),
        ),
    ];
    for (local, peer, expected) in cases {
        assert_eq!(
            local.negotiate(peer),
            expected,
            "negotiate {local} with {peer}"
        );
    }
}

#[test]
fn hello_samples_negotiate_protocol_and_capabilities() {
    let local = match decode_fixture_message("hello_v1_0.frame.hex") {
        NodeMessage::Hello(hello) => hello,
        other => panic!("unexpected message: {other:?}"),
    };
    assert_eq!(local.protocol, ProtocolVersion::new(1, 0));
    assert_eq!(
        local.capabilities,
        capabilities(&[("tcp", &[1]), ("tcp.complete", &[1]), ("websocket", &[1])])
    );
    let future_minor = Hello {
        node_id: PEER_NODE_ID.to_string(),
        addresses: vec!["192.168.1.20:7040".to_string()],
        protocol: ProtocolVersion::new(1, 1),
        capabilities: capabilities(&[("tcp", &[1]), ("websocket", &[1])]),
    };
    let negotiated_version = local
        .protocol
        .negotiate(future_minor.protocol)
        .expect("same-major minor versions are compatible");
    assert_eq!(negotiated_version, ProtocolVersion::new(1, 0));
    let negotiated_capabilities =
        negotiate_capabilities(&local.capabilities, &future_minor.capabilities)
            .expect("valid capability maps");
    assert_eq!(
        negotiated_capabilities,
        BTreeMap::from([("tcp".to_string(), 1), ("websocket".to_string(), 1),])
    );

    let incompatible = match decode_fixture_message("hello_v2_0.frame.hex") {
        NodeMessage::Hello(hello) => hello,
        other => panic!("unexpected message: {other:?}"),
    };
    assert_eq!(
        local.protocol.negotiate(incompatible.protocol),
        Err(VersionError::IncompatibleMajor {
            local: ProtocolVersion::new(1, 0),
            peer: ProtocolVersion::new(2, 0),
        })
    );
}

#[test]
fn capability_negotiation_matrix() {
    let tcp_1_2 = capabilities(&[("tcp", &[1, 2])]);
    let tcp_2_3 = capabilities(&[("tcp", &[2, 3])]);
    let tcp_1 = capabilities(&[("tcp", &[1])]);
    let tcp_2 = capabilities(&[("tcp", &[2])]);
    let empty = CapabilityMap::new();

    assert_eq!(
        negotiate_capabilities(&tcp_1_2, &tcp_2_3).expect("valid"),
        BTreeMap::from([("tcp".to_string(), 2)])
    );
    assert_eq!(
        negotiate_capabilities(&tcp_1, &tcp_2).expect("valid"),
        BTreeMap::new()
    );
    assert_eq!(
        negotiate_capabilities(&tcp_1, &empty).expect("valid"),
        BTreeMap::new()
    );
    assert_eq!(
        negotiate_capabilities(&empty, &empty).expect("valid"),
        BTreeMap::new()
    );
    assert_eq!(
        negotiate_capabilities(&tcp_1_2, &empty).expect("valid"),
        BTreeMap::new()
    );
    let unknown_on_one_side = capabilities(&[("future.feature", &[3])]);
    assert_eq!(
        negotiate_capabilities(&tcp_1_2, &unknown_on_one_side).expect("unknown is ignored"),
        BTreeMap::new()
    );
    let multi = capabilities(&[("tcp", &[1, 2]), ("file.transfer", &[2, 3])]);
    let peer = capabilities(&[("tcp", &[2]), ("file.transfer", &[1, 3])]);
    assert_eq!(
        negotiate_capabilities(&multi, &peer).expect("valid"),
        BTreeMap::from([("file.transfer".to_string(), 3), ("tcp".to_string(), 2),])
    );

    let zero = capabilities(&[("tcp", &[0])]);
    assert_eq!(
        negotiate_capabilities(&zero, &tcp_1),
        Err(CapabilityError::NonPositiveVersion {
            capability: "tcp".to_string(),
            version: 0,
        })
    );
    let bad_name = capabilities(&[("Bad Name", &[1])]);
    assert_eq!(
        negotiate_capabilities(&bad_name, &tcp_1),
        Err(CapabilityError::InvalidName {
            name: "Bad Name".to_string()
        })
    );
    let duplicate = capabilities(&[("tcp", &[1, 1])]);
    assert_eq!(
        negotiate_capabilities(&duplicate, &tcp_1),
        Err(CapabilityError::DuplicateVersion {
            capability: "tcp".to_string(),
            version: 1,
        })
    );
}

#[test]
fn message_validation_rejects_invalid_fields() {
    let invalid_hello = NodeMessage::Hello(Hello {
        node_id: "not-hex".to_string(),
        addresses: vec!["127.0.0.1:7040".to_string()],
        protocol: ProtocolVersion::new(1, 0),
        capabilities: CapabilityMap::new(),
    });
    assert!(matches!(
        encode_message(&invalid_hello),
        Err(MessageError::Validate(ValidationError::InvalidNodeId {
            field: "hello.node_id"
        }))
    ));

    let zero_capability = NodeMessage::Hello(Hello {
        node_id: SAMPLE_NODE_ID.to_string(),
        addresses: vec!["127.0.0.1:7040".to_string()],
        protocol: ProtocolVersion::new(1, 0),
        capabilities: capabilities(&[("tcp", &[0])]),
    });
    assert!(matches!(
        encode_message(&zero_capability),
        Err(MessageError::Validate(ValidationError::Capability(
            CapabilityError::NonPositiveVersion { .. }
        )))
    ));

    let invalid_path = NodeMessage::ServiceInvoke(ServiceInvoke {
        service_path: "v1/models".to_string(),
        grant_id: None,
        upgrade: None,
    });
    assert!(matches!(
        encode_message(&invalid_path),
        Err(MessageError::Validate(ValidationError::InvalidServicePath))
    ));

    let http_without_endpoint = NodeMessage::DirectoryUpdate(DirectoryUpdate {
        node_id: SAMPLE_NODE_ID.to_string(),
        node_name: "gpu-01".to_string(),
        version: 1,
        grant_id: None,
        entries: vec![DirectoryEntry {
            service: ServiceSummary {
                entry_id: "ollama-http".to_string(),
                name: "ollama".to_string(),
                endpoint_type: EndpointType::HttpPath,
                endpoint: None,
                group_id: "gpu".to_string(),
                group_name: "GPU services".to_string(),
            },
            status: ServiceStatus::Unknown,
            last_updated: 0,
        }],
    });
    assert!(matches!(
        encode_message(&http_without_endpoint),
        Err(MessageError::Validate(
            ValidationError::MissingHttpEndpoint { .. }
        ))
    ));

    let tcp_with_endpoint = NodeMessage::DirectoryUpdate(DirectoryUpdate {
        node_id: SAMPLE_NODE_ID.to_string(),
        node_name: "gpu-01".to_string(),
        version: 1,
        grant_id: None,
        entries: vec![DirectoryEntry {
            service: ServiceSummary {
                entry_id: "webui-tcp".to_string(),
                name: "webui".to_string(),
                endpoint_type: EndpointType::TcpPort,
                endpoint: Some("/webui/".to_string()),
                group_id: "gpu".to_string(),
                group_name: "GPU services".to_string(),
            },
            status: ServiceStatus::Unknown,
            last_updated: 0,
        }],
    });
    assert!(matches!(
        encode_message(&tcp_with_endpoint),
        Err(MessageError::Validate(
            ValidationError::UnexpectedTcpEndpoint { .. }
        ))
    ));

    let duplicate_entries = NodeMessage::DirectoryUpdate(DirectoryUpdate {
        node_id: SAMPLE_NODE_ID.to_string(),
        node_name: "gpu-01".to_string(),
        version: 1,
        grant_id: None,
        entries: vec![
            DirectoryEntry {
                service: ServiceSummary {
                    entry_id: "duplicate".to_string(),
                    name: "first".to_string(),
                    endpoint_type: EndpointType::TcpPort,
                    endpoint: None,
                    group_id: "gpu".to_string(),
                    group_name: "GPU services".to_string(),
                },
                status: ServiceStatus::Unknown,
                last_updated: 0,
            },
            DirectoryEntry {
                service: ServiceSummary {
                    entry_id: "duplicate".to_string(),
                    name: "second".to_string(),
                    endpoint_type: EndpointType::TcpPort,
                    endpoint: None,
                    group_id: "gpu".to_string(),
                    group_name: "GPU services".to_string(),
                },
                status: ServiceStatus::Unknown,
                last_updated: 0,
            },
        ],
    });
    assert!(matches!(
        encode_message(&duplicate_entries),
        Err(MessageError::Validate(
            ValidationError::DuplicateEntryId { .. }
        ))
    ));
}

#[test]
fn directory_update_sample_never_contains_upstream() {
    let payload = decode_single_frame(&sample_bytes("directory_update.frame.hex"));
    let text = String::from_utf8_lossy(&payload);
    assert!(
        !text.contains("upstream"),
        "shared directory payload must not expose upstream addresses"
    );
}

#[test]
fn unknown_optional_fields_are_ignored_across_layers() {
    let hello_payload = decode_single_frame(&sample_bytes("hello_unknown_fields.frame.hex"));
    let decoded_hello =
        decode_message(&hello_payload).expect("unknown hello fields must be ignored");
    assert_eq!(
        decoded_hello,
        NodeMessage::Hello(expected_hello_v1_0()),
        "unknown fields do not change known field values"
    );
    let canonical_hello_payload = decode_single_frame(&sample_bytes("hello_v1_0.frame.hex"));
    assert_eq!(
        encode_message(&decoded_hello).expect("re-encode hello"),
        canonical_hello_payload,
        "unknown hello fields are dropped on canonical re-encode"
    );

    let update_payload =
        decode_single_frame(&sample_bytes("directory_update_unknown_fields.frame.hex"));
    let decoded_update =
        decode_message(&update_payload).expect("unknown directory update fields must be ignored");
    assert_eq!(
        decoded_update,
        NodeMessage::DirectoryUpdate(expected_directory_update()),
        "unknown fields do not change known directory values"
    );
    let canonical_update_payload = decode_single_frame(&sample_bytes("directory_update.frame.hex"));
    let reencoded = encode_message(&decoded_update).expect("re-encode directory update");
    assert_eq!(
        reencoded, canonical_update_payload,
        "unknown directory fields are dropped on canonical re-encode"
    );
    assert!(
        !String::from_utf8_lossy(&reencoded).contains("upstream"),
        "unknown upstream field from wire input must not be exposed"
    );
}

#[test]
fn map_shaped_structures_reject_positional_arrays() {
    let outer_array = decode_single_frame(&sample_bytes("reject_envelope_array.frame.hex"));
    assert!(matches!(
        decode_message(&outer_array),
        Err(MessageError::UnsupportedEnvelope { .. })
    ));
    let cases = [
        ("reject_array_body.frame.hex", "directory.sync.body"),
        ("reject_positional_protocol.frame.hex", "hello.protocol"),
        (
            "reject_positional_service.frame.hex",
            "directory.update.entries[].service",
        ),
        (
            "reject_positional_entry.frame.hex",
            "directory.update.entries[]",
        ),
    ];
    for (name, expected_path) in cases {
        let payload = decode_single_frame(&sample_bytes(name));
        match decode_message(&payload) {
            Err(MessageError::InvalidShape { path, expected }) => {
                assert_eq!(path, expected_path, "sample {name}");
                assert_eq!(expected, "map", "sample {name}");
            }
            other => panic!("sample {name} must fail with InvalidShape(map), got {other:?}"),
        }
    }

    let mut mutated_sync = decode_single_frame(&sample_bytes("directory_sync.frame.hex"));
    assert_eq!(mutated_sync.last(), Some(&0x80));
    *mutated_sync.last_mut().expect("payload is non-empty") = 0x90;
    assert_eq!(
        mutated_sync,
        decode_single_frame(&sample_bytes("reject_array_body.frame.hex")),
        "empty array body regression fixture matches the review mutation"
    );
    assert!(matches!(
        decode_message(&mutated_sync),
        Err(MessageError::InvalidShape {
            path: "directory.sync.body",
            expected: "map"
        })
    ));
}

#[test]
fn endpoint_key_presence_rejects_explicit_nil() {
    let tcp_payload = decode_single_frame(&sample_bytes("reject_tcp_endpoint_nil.frame.hex"));
    assert!(matches!(
        decode_message(&tcp_payload),
        Err(MessageError::Validate(ValidationError::UnexpectedTcpEndpoint {
            entry_id
        })) if entry_id == "webui-tcp"
    ));
    let http_payload = decode_single_frame(&sample_bytes("reject_http_endpoint_nil.frame.hex"));
    assert!(matches!(
        decode_message(&http_payload),
        Err(MessageError::Validate(ValidationError::MissingHttpEndpoint {
            entry_id
        })) if entry_id == "ollama-http"
    ));
    assert_eq!(
        decode_fixture_message("directory_update.frame.hex"),
        NodeMessage::DirectoryUpdate(expected_directory_update()),
        "canonical samples (TCP without endpoint key) still decode"
    );
}

#[test]
fn address_validation_enforces_ip_port_boundaries() {
    let ipv6_payload = decode_single_frame(&sample_bytes("hello_ipv6.frame.hex"));
    let ipv6 = decode_message(&ipv6_payload).expect("valid IPv4/IPv6 addresses decode");
    assert_eq!(
        ipv6,
        NodeMessage::Hello(Hello {
            node_id: SAMPLE_NODE_ID.to_string(),
            addresses: vec![
                "[2001:db8::1]:7040".to_string(),
                "127.0.0.1:7040".to_string(),
            ],
            protocol: ProtocolVersion::new(1, 0),
            capabilities: capabilities(&[
                ("tcp", &[1]),
                ("tcp.complete", &[1]),
                ("websocket", &[1]),
            ]),
        })
    );
    assert_eq!(
        encode_message(&ipv6).expect("re-encode IPv6 hello"),
        ipv6_payload
    );

    let valid_addresses = [
        "192.168.1.10:7040",
        "10.0.0.1:1",
        "127.0.0.1:65535",
        "[2001:db8::1]:7040",
        "[::1]:7040",
    ];
    let valid_message = NodeMessage::Hello(Hello {
        node_id: SAMPLE_NODE_ID.to_string(),
        addresses: valid_addresses
            .iter()
            .map(|address| (*address).to_string())
            .collect(),
        protocol: ProtocolVersion::new(1, 0),
        capabilities: CapabilityMap::new(),
    });
    let encoded = encode_message(&valid_message).expect("valid socket addresses encode");
    assert_eq!(
        decode_message(&encoded).expect("valid socket addresses decode"),
        valid_message
    );

    for name in [
        "reject_invalid_address_hostname.frame.hex",
        "reject_invalid_address_unbracketed_ipv6.frame.hex",
        "reject_invalid_address_zero_port.frame.hex",
        "reject_invalid_address_unspecified.frame.hex",
    ] {
        let payload = decode_single_frame(&sample_bytes(name));
        assert!(
            matches!(
                decode_message(&payload),
                Err(MessageError::Validate(ValidationError::InvalidAddress {
                    index: 0
                }))
            ),
            "sample {name} must reject with InvalidAddress"
        );
    }

    let invalid_addresses = [
        "example.com:7040",
        "192.168.1.10",
        "192.168.1.10:0",
        "192.168.1.10:65536",
        "2001:db8::1:7040",
        "[2001:db8::1]",
        "tcp://192.168.1.10:7040",
        "192.168.1.10:7040/path",
        "0.0.0.0:7040",
        "[::]:7040",
        "",
    ];
    for invalid in invalid_addresses {
        let message = NodeMessage::Hello(Hello {
            node_id: SAMPLE_NODE_ID.to_string(),
            addresses: vec!["127.0.0.1:7040".to_string(), invalid.to_string()],
            protocol: ProtocolVersion::new(1, 0),
            capabilities: CapabilityMap::new(),
        });
        assert!(
            matches!(
                encode_message(&message),
                Err(MessageError::Validate(ValidationError::InvalidAddress {
                    index: 1
                }))
            ),
            "invalid address {invalid:?} must be rejected"
        );
    }
}

#[test]
fn duplicate_known_map_keys_are_rejected_before_conversion() {
    let cases = [
        (
            "reject_duplicate_capability_zero_first.frame.hex",
            "hello.capabilities",
            "tcp",
        ),
        (
            "reject_duplicate_capability_zero_last.frame.hex",
            "hello.capabilities",
            "tcp",
        ),
        (
            "reject_duplicate_capability_conflict_1_first.frame.hex",
            "hello.capabilities",
            "tcp",
        ),
        (
            "reject_duplicate_capability_conflict_2_first.frame.hex",
            "hello.capabilities",
            "tcp",
        ),
        (
            "reject_duplicate_protocol_key.frame.hex",
            "hello.protocol",
            "major",
        ),
        (
            "reject_duplicate_service_key.frame.hex",
            "directory.update.entries[].service",
            "group_name",
        ),
        (
            "reject_duplicate_envelope_key.frame.hex",
            "envelope",
            "type",
        ),
    ];
    for (name, expected_path, expected_key) in cases {
        let payload = decode_single_frame(&sample_bytes(name));
        match decode_message(&payload) {
            Err(MessageError::DuplicateKey { path, key }) => {
                assert_eq!(path, expected_path, "sample {name}");
                assert_eq!(key, expected_key, "sample {name}");
            }
            other => panic!("sample {name} must fail with DuplicateKey, got {other:?}"),
        }
    }
}

#[test]
fn legacy_flat_frames_are_rejected_before_inner_decode() {
    for name in [
        "legacy_hello_v1_0.frame.hex",
        "legacy_hello_v1_1.frame.hex",
        "legacy_hello_v1_2_tcp3.frame.hex",
        "legacy_hello_v2_0.frame.hex",
    ] {
        let payload = decode_single_frame(&sample_bytes(name));
        assert!(
            matches!(
                decode_message(&payload),
                Err(MessageError::UnsupportedEnvelope { .. })
            ),
            "legacy sample {name} must be rejected at the outer envelope"
        );
    }

    // A legacy flat frame never reaches inner version or capability logic.
    let legacy_v2 = decode_single_frame(&sample_bytes("legacy_hello_v2_0.frame.hex"));
    assert!(matches!(
        decode_message(&legacy_v2),
        Err(MessageError::UnsupportedEnvelope { .. })
    ));
}

#[test]
fn outer_envelope_rejections_are_reported_as_unsupported_envelope() {
    for name in [
        "reject_outer_missing_envelope.frame.hex",
        "reject_outer_wrong_envelope.frame.hex",
        "reject_outer_extra_key.frame.hex",
        "reject_outer_duplicate_key.frame.hex",
        "reject_outer_array.frame.hex",
        "reject_envelope_array.frame.hex",
    ] {
        let payload = decode_single_frame(&sample_bytes(name));
        assert!(
            matches!(
                decode_message(&payload),
                Err(MessageError::UnsupportedEnvelope { .. })
            ),
            "sample {name} must fail with UnsupportedEnvelope"
        );
    }
}
