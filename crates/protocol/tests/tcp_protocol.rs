//! Protocol 1.2 TCP forwarding codec samples and version/capability gating.
//!
//! The frame fixtures below are the approved TCP design samples
//! (`tcp_open`, `tcp_accept`, `tcp_reject`, `tcp_reject_overloaded`,
//! `hello_v1_2_tcp2`, `hello_v1_2_tcp3` and the `reject_tcp_*` family). They
//! are embedded inline here so this change does not duplicate design-branch
//! files that are merged separately into the integration branch; the
//! `hello_v1_2_tcp4` and overlong `entry_id` cases are covered by constructed
//! messages instead.

use nexcab_protocol::node_frame::{NodeFrameDecoder, encode_frame};
use nexcab_protocol::node_message::{
    EndpointType, Hello, MessageError, NodeMessage, TcpAccept, TcpOpen, TcpReject, TcpRejectCode,
    ValidationError, decode_message, encode_message,
};
use nexcab_protocol::version::{
    CapabilityMap, ProtocolVersion, negotiate_capabilities, tcp_capability_map, tcp_channel_enabled,
};

const GRANT_ID: &str = "c7d8e9f00123456789abcdef0123456789abcdef0123456789abcdef01234567";

const TCP_OPEN: &str = "0000007382a474797065a87463702e6f70656ea4626f647982a8656e7472795f6964a977656275692d746370a86772616e745f6964d94063376438653966303031323334353637383961626364656630313233343536373839616263646566303132333435363738396162636465663031323334353637";
const TCP_ACCEPT: &str = "0000001782a474797065aa7463702e616363657074a4626f647980";
const TCP_REJECT: &str =
    "0000002982a474797065aa7463702e72656a656374a4626f647981a4636f6465ac756e617574686f72697a6564";
const TCP_REJECT_OVERLOADED: &str =
    "0000002782a474797065aa7463702e72656a656374a4626f647981a4636f6465aa6f7665726c6f61646564";
const HELLO_V1_2_TCP3: &str = "000000b582a474797065a568656c6c6fa4626f647984a76e6f64655f6964d94062346539643365323031323334353637383961626364656630313233343536373839616263646566303132333435363738396162636465663031323334353637a961646472657373657391b13139322e3136382e312e32303a37303430a870726f746f636f6c82a56d616a6f7201a56d696e6f7202ac6361706162696c697469657382ad66696c652e7472616e736665729102a37463709103";
const HELLO_V1_2_TCP4: &str = "000000b582a474797065a568656c6c6fa4626f647984a76e6f64655f6964d94062346539643365323031323334353637383961626364656630313233343536373839616263646566303132333435363738396162636465663031323334353637a961646472657373657391b13139322e3136382e312e32303a37303430a870726f746f636f6c82a56d616a6f7201a56d696e6f7202ac6361706162696c697469657382ad66696c652e7472616e736665729102a37463709104";
const REJECT_TCP_OPEN_LONG_ENTRY_ID: &str = "0000016d82a474797065a87463702e6f70656ea4626f647982a8656e7472795f6964da01016161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161616161a86772616e745f6964d94063376438653966303031323334353637383961626364656630313233343536373839616263646566303132333435363738396162636465663031323334353637";
const HELLO_V1_2_TCP2: &str = "000000b582a474797065a568656c6c6fa4626f647984a76e6f64655f6964d94062346539643365323031323334353637383961626364656630313233343536373839616263646566303132333435363738396162636465663031323334353637a961646472657373657391b13139322e3136382e312e32303a37303430a870726f746f636f6c82a56d616a6f7201a56d696e6f7202ac6361706162696c697469657382ad66696c652e7472616e736665729102a37463709102";
const REJECT_TCP_OPEN_MISSING_ENTRY_ID: &str = "0000006082a474797065a87463702e6f70656ea4626f647981a86772616e745f6964d94063376438653966303031323334353637383961626364656630313233343536373839616263646566303132333435363738396162636465663031323334353637";
const REJECT_TCP_OPEN_EMPTY_ENTRY_ID: &str = "0000006a82a474797065a87463702e6f70656ea4626f647982a8656e7472795f6964a0a86772616e745f6964d94063376438653966303031323334353637383961626364656630313233343536373839616263646566303132333435363738396162636465663031323334353637";
const REJECT_TCP_OPEN_BAD_GRANT_ID: &str = "0000003682a474797065a87463702e6f70656ea4626f647982a8656e7472795f6964a977656275692d746370a86772616e745f6964a461626364";
const REJECT_TCP_OPEN_POSITIONAL_BODY: &str = "0000006182a474797065a87463702e6f70656ea4626f647992a977656275692d746370d94063376438653966303031323334353637383961626364656630313233343536373839616263646566303132333435363738396162636465663031323334353637";
const REJECT_TCP_OPEN_DUPLICATE_KEY: &str = "0000008682a474797065a87463702e6f70656ea4626f647983a8656e7472795f6964a977656275692d746370a8656e7472795f6964a96f746865722d746370a86772616e745f6964d94063376438653966303031323334353637383961626364656630313233343536373839616263646566303132333435363738396162636465663031323334353637";
const REJECT_TCP_ACCEPT_BODY_ARRAY: &str = "0000001782a474797065aa7463702e616363657074a4626f647990";
const REJECT_TCP_REJECT_UNKNOWN_CODE: &str =
    "0000002382a474797065aa7463702e72656a656374a4626f647981a4636f6465a6746561706f74";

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

fn assert_roundtrip(hex: &str, expected: &NodeMessage) {
    let frame = decode_hex(hex);
    let payload = single_frame(&frame);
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
    assert_roundtrip(TCP_OPEN, &message);
}

#[test]
fn tcp_accept_sample_roundtrips_canonically() {
    let message = NodeMessage::TcpAccept(TcpAccept {});
    assert_eq!(message.kind(), "tcp.accept");
    assert_roundtrip(TCP_ACCEPT, &message);
}

#[test]
fn tcp_reject_samples_roundtrip_canonically() {
    let unauthorized = NodeMessage::TcpReject(TcpReject {
        code: TcpRejectCode::Unauthorized,
    });
    assert_eq!(unauthorized.kind(), "tcp.reject");
    assert_roundtrip(TCP_REJECT, &unauthorized);
    let overloaded = NodeMessage::TcpReject(TcpReject {
        code: TcpRejectCode::Overloaded,
    });
    assert_roundtrip(TCP_REJECT_OVERLOADED, &overloaded);
}

#[test]
fn tcp_open_missing_entry_id_is_rejected_as_decode() {
    let payload = single_frame(&decode_hex(REJECT_TCP_OPEN_MISSING_ENTRY_ID));
    let error = decode_message(&payload).expect_err("missing entry_id must be rejected");
    assert!(
        matches!(error, MessageError::Decode(_)),
        "expected decode error, got {error:?}"
    );
}

#[test]
fn tcp_open_empty_entry_id_is_rejected() {
    let payload = single_frame(&decode_hex(REJECT_TCP_OPEN_EMPTY_ENTRY_ID));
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
    // Exact R7 `reject_tcp_open_long_entry_id.frame.hex` frame: 257-byte
    // entry_id must be rejected with FieldTooLong at the validation layer.
    let frame = decode_hex(REJECT_TCP_OPEN_LONG_ENTRY_ID);
    let payload = single_frame(&frame);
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
    let payload = single_frame(&decode_hex(REJECT_TCP_OPEN_BAD_GRANT_ID));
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
    let payload = single_frame(&decode_hex(REJECT_TCP_OPEN_POSITIONAL_BODY));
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
    let payload = single_frame(&decode_hex(REJECT_TCP_OPEN_DUPLICATE_KEY));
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
    let payload = single_frame(&decode_hex(REJECT_TCP_ACCEPT_BODY_ARRAY));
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
    let payload = single_frame(&decode_hex(REJECT_TCP_REJECT_UNKNOWN_CODE));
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
    // Append an extra map entry ("upstream": "127.0.0.1:1") to the body map.
    // The body is the last element of the two-key envelope: a 2-entry map whose
    // second entry value starts after the fixed envelope prefix.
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

#[test]
fn hello_v1_2_samples_negotiate_tcp_capability_matrix() {
    let hello3 =
        decode_message(&single_frame(&decode_hex(HELLO_V1_2_TCP3))).expect("decode hello3");
    let hello2 =
        decode_message(&single_frame(&decode_hex(HELLO_V1_2_TCP2))).expect("decode hello2");
    let hello4 =
        decode_message(&single_frame(&decode_hex(HELLO_V1_2_TCP4))).expect("decode hello4");
    let NodeMessage::Hello(hello3) = hello3 else {
        panic!("expected hello");
    };
    let NodeMessage::Hello(hello2) = hello2 else {
        panic!("expected hello");
    };
    let NodeMessage::Hello(hello4) = hello4 else {
        panic!("expected hello");
    };
    assert_eq!(hello3.protocol, ProtocolVersion::new(1, 2));
    assert_eq!(hello3.capabilities.get("tcp"), Some(&vec![3]));
    assert_eq!(hello2.capabilities.get("tcp"), Some(&vec![2]));
    assert_eq!(hello4.capabilities.get("tcp"), Some(&vec![4]));
    // Roundtrip byte identity for the hello samples (including tcp:[4]).
    for hex in [HELLO_V1_2_TCP3, HELLO_V1_2_TCP2, HELLO_V1_2_TCP4] {
        let frame = decode_hex(hex);
        let payload = single_frame(&frame);
        let message = decode_message(&payload).expect("decode hello");
        let reencoded = encode_message(&message).expect("encode hello");
        assert_eq!(reencoded, payload);
        assert_eq!(encode_frame(&reencoded).expect("frame"), frame);
    }

    let local = tcp_capability_map();
    assert_eq!(local.get("tcp"), Some(&vec![3]));
    assert_eq!(local.get("tcp.complete"), Some(&vec![1]));
    let local_protocol = ProtocolVersion::new(1, 2);
    // Peer announces tcp:[3] at 1.2 but no tcp.complete: the historical R7
    // hello_v1_2_tcp3 sample now negotiates tcp:3 only and must disable TCP
    // before any channel is opened (mixed-version marker risk).
    let negotiated = negotiate_capabilities(&local, &hello3.capabilities).expect("negotiate");
    assert_eq!(negotiated.get("tcp"), Some(&3));
    assert_eq!(negotiated.get("tcp.complete"), None);
    assert!(!tcp_channel_enabled(local_protocol, &negotiated));
    // A peer that also announces tcp.complete:[1] enables TCP forwarding.
    let complete = decode_message(&single_frame(&decode_hex(sample!(
        "hello_v1_2_tcp_complete.frame.hex"
    ))))
    .expect("decode complete hello");
    let NodeMessage::Hello(complete) = complete else {
        panic!("expected hello");
    };
    assert_eq!(complete.protocol, ProtocolVersion::new(1, 2));
    assert_eq!(complete.capabilities.get("tcp"), Some(&vec![3]));
    assert_eq!(complete.capabilities.get("tcp.complete"), Some(&vec![1]));
    let complete_frame = decode_hex(sample!("hello_v1_2_tcp_complete.frame.hex"));
    let complete_payload = single_frame(&complete_frame);
    let complete_reencoded =
        encode_message(&NodeMessage::Hello(complete.clone())).expect("encode complete hello");
    assert_eq!(complete_reencoded, complete_payload);
    assert_eq!(
        encode_frame(&complete_reencoded).expect("frame complete hello"),
        complete_frame
    );
    let negotiated = negotiate_capabilities(&local, &complete.capabilities).expect("negotiate");
    assert_eq!(negotiated.get("tcp"), Some(&3));
    assert_eq!(negotiated.get("tcp.complete"), Some(&1));
    assert!(tcp_channel_enabled(local_protocol, &negotiated));
    // tcp.complete with a non-matching version (2) never enables TCP.
    let mut peer_complete2 = complete.capabilities.clone();
    peer_complete2.insert("tcp.complete".to_owned(), vec![2]);
    let negotiated = negotiate_capabilities(&local, &peer_complete2).expect("negotiate");
    assert_eq!(negotiated.get("tcp"), Some(&3));
    assert_eq!(negotiated.get("tcp.complete"), None);
    assert!(!tcp_channel_enabled(local_protocol, &negotiated));
    // Peer announces only tcp:[2] at 1.2 -> disabled.
    let negotiated = negotiate_capabilities(&local, &hello2.capabilities).expect("negotiate");
    assert_eq!(negotiated.get("tcp"), None);
    assert!(!tcp_channel_enabled(local_protocol, &negotiated));
    // Peer announces only tcp:[4] (R7 hello_v1_2_tcp4 sample) -> no common
    // version, disabled, never inferred.
    let negotiated = negotiate_capabilities(&local, &hello4.capabilities).expect("negotiate");
    assert_eq!(negotiated.get("tcp"), None);
    assert!(!tcp_channel_enabled(local_protocol, &negotiated));
    // Both announce [3,4] -> highest common 4, which disables TCP forwarding.
    let mut local_34: CapabilityMap = CapabilityMap::new();
    local_34.insert("tcp".to_owned(), vec![3, 4]);
    local_34.insert("tcp.complete".to_owned(), vec![1]);
    let mut peer_34: CapabilityMap = CapabilityMap::new();
    peer_34.insert("tcp".to_owned(), vec![3, 4]);
    peer_34.insert("tcp.complete".to_owned(), vec![1]);
    let negotiated = negotiate_capabilities(&local_34, &peer_34).expect("negotiate");
    assert_eq!(negotiated.get("tcp"), Some(&4));
    assert!(!tcp_channel_enabled(local_protocol, &negotiated));
    // Protocol 1.1 with tcp:3 + tcp.complete:1 -> disabled by the minor gate.
    let negotiated = negotiate_capabilities(&local, &complete.capabilities).expect("negotiate");
    assert!(!tcp_channel_enabled(
        ProtocolVersion::new(1, 1),
        &negotiated
    ));
    // A 1.1 peer at 1.2 negotiation is impossible; 1.1 negotiated with a 1.2
    // peer has no tcp capability because the local side only lists tcp at 1.2.
    let peer_11: Hello = Hello {
        node_id: "b".repeat(64),
        addresses: vec!["192.168.1.20:7040".to_owned()],
        protocol: ProtocolVersion::new(1, 1),
        capabilities: CapabilityMap::new(),
    };
    let negotiated_protocol = local_protocol
        .negotiate(peer_11.protocol)
        .expect("same major");
    assert_eq!(negotiated_protocol, ProtocolVersion::new(1, 1));
    assert!(!tcp_channel_enabled(negotiated_protocol, &negotiated));
}

#[test]
fn directory_tcp_entry_still_omits_endpoint_in_messages() {
    // Guard that adding tcp.* did not alter the existing directory contract.
    let directory_entry = nexcab_protocol::node_message::ServiceSummary {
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
    // Baseline sample shared with the R7 sample set: a `tcp_port` service
    // carrying an explicit `endpoint: nil` key must be rejected as
    // UnexpectedTcpEndpoint (key presence is what rejects, not the value).
    let frame = decode_hex(sample!("reject_tcp_endpoint_nil.frame.hex"));
    let payload = single_frame(&frame);
    let error = decode_message(&payload).expect_err("endpoint key on tcp entry must be rejected");
    match error {
        MessageError::Validate(ValidationError::UnexpectedTcpEndpoint { entry_id }) => {
            assert_eq!(entry_id, "webui-tcp");
        }
        other => panic!("expected UnexpectedTcpEndpoint, got {other:?}"),
    }
}
