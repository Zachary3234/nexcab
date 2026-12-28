//! SQLite restart roundtrip sample for the protocol baseline.
//!
//! The sample directory snapshot lives under `docs/protocols/samples/` and is
//! stored, reopened, and compared across store restarts.

use std::path::Path;

use nexcab_daemon::directory_store::{DirectoryStore, StoreError};
use nexcab_protocol::framing::NodeFrameDecoder;
use nexcab_protocol::message::{
    DirectoryEntry, DirectoryUpdate, EndpointType, MessageError, NodeMessage, ServiceStatus,
    ServiceSummary, ValidationError, decode_message,
};
use rusqlite::Connection;

const SAMPLE_FRAME_HEX: &str =
    include_str!("../../../docs/protocols/samples/directory_update.frame.hex");
const TCP_ENDPOINT_NIL_FRAME_HEX: &str =
    include_str!("../../../docs/protocols/samples/legacy_reject_tcp_endpoint_nil.frame.hex");
const POSITIONAL_SERVICE_FRAME_HEX: &str =
    include_str!("../../../docs/protocols/samples/legacy_reject_positional_service.frame.hex");
const OTHER_NODE_ID: &str = "c5fa04f30123456789abcdef0123456789abcdef0123456789abcdef01234567";
/// Node identity written into the `local_identity` row of the test database.
/// The store itself keys snapshots by source node and never reads this row.
const STORE_NODE_ID: &str = "a3f8c2d10123456789abcdef0123456789abcdef0123456789abcdef01234567";

fn decode_hex(text: &str) -> Vec<u8> {
    let digits: Vec<u8> = text
        .bytes()
        .filter(|byte| !byte.is_ascii_whitespace())
        .collect();
    assert!(digits.len().is_multiple_of(2));
    digits
        .chunks(2)
        .map(|pair| {
            u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16)
                .expect("valid hex digits")
        })
        .collect()
}

fn frame_payload(frame_hex: &str) -> Vec<u8> {
    let frame = decode_hex(frame_hex);
    let mut decoder = NodeFrameDecoder::new();
    let mut frames = decoder.feed(&frame).expect("sample frame decodes");
    decoder.finish().expect("sample frame is complete");
    assert_eq!(frames.len(), 1);
    frames.remove(0)
}

fn sample_update() -> DirectoryUpdate {
    let payload = frame_payload(SAMPLE_FRAME_HEX);
    let message = decode_message(&payload).expect("sample message decodes");
    let NodeMessage::DirectoryUpdate(update) = message else {
        panic!("sample fixture must be a directory.update message");
    };
    update
}

fn open_store(path: &Path) -> DirectoryStore {
    // The store requires an existing complete v1 database; restart scenarios
    // reuse the same path, so create the fixture only when it is missing.
    if !path.exists() {
        nexcab_daemon::storage::create_database(path, STORE_NODE_ID)
            .expect("create complete v1 database fixture");
    }
    DirectoryStore::open(path).expect("open directory store")
}

#[test]
fn directory_sample_persists_across_store_restart() {
    let update = sample_update();
    let directory = tempfile::tempdir().expect("temp directory");
    let database_path = directory.path().join("directory.sqlite");

    {
        let mut store = open_store(&database_path);
        store
            .replace_snapshot(&update)
            .expect("store sample snapshot");
    }
    assert!(database_path.exists());
    assert!(
        std::fs::metadata(&database_path)
            .expect("db metadata")
            .len()
            > 0
    );

    let reopened = open_store(&database_path);
    let loaded = reopened
        .load_snapshot(&update.node_id)
        .expect("load snapshot after restart");
    assert_eq!(loaded, Some(update.clone()));
    assert_eq!(
        reopened.load_all().expect("load all snapshots"),
        vec![update]
    );
}

#[test]
fn replaced_and_empty_snapshots_survive_restart() {
    let original = sample_update();
    let mut replaced = original.clone();
    replaced.version = 8;
    replaced
        .entries
        .retain(|entry| entry.service.entry_id == "webui-tcp");
    let mut cleared = original.clone();
    cleared.version = 9;
    cleared.entries.clear();

    let directory = tempfile::tempdir().expect("temp directory");
    let database_path = directory.path().join("replace.sqlite");
    {
        let mut store = open_store(&database_path);
        store.replace_snapshot(&original).expect("store original");
        store.replace_snapshot(&replaced).expect("replace snapshot");
        store
            .replace_snapshot(&cleared)
            .expect("store empty snapshot");
    }

    {
        let mut reopened = open_store(&database_path);
        let loaded = reopened
            .load_snapshot(&original.node_id)
            .expect("load replaced snapshot")
            .expect("snapshot present");
        assert_eq!(loaded, cleared);
        assert!(loaded.entries.is_empty());
        assert_eq!(loaded.node_id, original.node_id);
        assert_eq!(loaded.node_name, original.node_name);
        assert_eq!(loaded.version, 9);
        assert!(reopened.remove_snapshot(&original.node_id).expect("remove"));
        assert!(
            !reopened
                .remove_snapshot(&original.node_id)
                .expect("remove missing")
        );
    }

    let reopened = open_store(&database_path);
    assert_eq!(
        reopened
            .load_snapshot(&original.node_id)
            .expect("load removed snapshot"),
        None
    );
}

#[test]
fn multiple_source_snapshots_stay_isolated_across_restart() {
    let mut first = sample_update();
    first.node_id = OTHER_NODE_ID.to_string();
    first.node_name = "nas-01".to_string();
    first.version = 11;
    first.entries = vec![DirectoryEntry {
        service: ServiceSummary {
            entry_id: "smb-tcp".to_string(),
            name: "smb".to_string(),
            endpoint_type: EndpointType::TcpPort,
            endpoint: None,
            group_id: "nas".to_string(),
            group_name: "NAS services".to_string(),
        },
        status: ServiceStatus::Unhealthy,
        last_updated: 1_734_000_100,
    }];
    let second = sample_update();

    let directory = tempfile::tempdir().expect("temp directory");
    let database_path = directory.path().join("multi.sqlite");
    {
        let mut store = open_store(&database_path);
        store.replace_snapshot(&first).expect("store first source");
        store
            .replace_snapshot(&second)
            .expect("store second source");
    }

    let reopened = open_store(&database_path);
    assert_eq!(
        reopened.load_snapshot(&first.node_id).expect("load first"),
        Some(first.clone())
    );
    assert_eq!(
        reopened
            .load_snapshot(&second.node_id)
            .expect("load second"),
        Some(second.clone())
    );
    let mut expected = vec![first, second];
    expected.sort_by(|left, right| left.node_id.cmp(&right.node_id));
    assert_eq!(reopened.load_all().expect("load all"), expected);
}

#[test]
fn invalid_snapshot_does_not_change_stored_row() {
    let original = sample_update();
    let directory = tempfile::tempdir().expect("temp directory");
    let database_path = directory.path().join("invalid.sqlite");
    let mut store = open_store(&database_path);
    store.replace_snapshot(&original).expect("store original");

    let mut invalid = original.clone();
    invalid.version = 8;
    invalid.entries[1].service.endpoint = Some("/not-allowed-for-tcp/".to_string());
    assert!(matches!(
        store.replace_snapshot(&invalid),
        Err(StoreError::Codec(MessageError::Validate(
            ValidationError::UnexpectedTcpEndpoint { .. }
        )))
    ));

    let mut out_of_range = original.clone();
    out_of_range.version = u64::MAX;
    assert!(matches!(
        store.replace_snapshot(&out_of_range),
        Err(StoreError::VersionOutOfRange { .. })
    ));
    assert_eq!(
        store
            .load_snapshot(&original.node_id)
            .expect("load original"),
        Some(original)
    );
}

#[test]
fn corrupt_stored_payload_is_rejected_on_load() {
    let original = sample_update();
    let directory = tempfile::tempdir().expect("temp directory");
    let database_path = directory.path().join("corrupt.sqlite");
    {
        let mut store = open_store(&database_path);
        store.replace_snapshot(&original).expect("store original");
    }
    {
        let raw = Connection::open(&database_path).expect("open raw sqlite");
        raw.execute(
            "UPDATE directory_snapshots SET snapshot = ?1 WHERE node_id = ?2",
            rusqlite::params![vec![0xc1u8], original.node_id],
        )
        .expect("corrupt snapshot blob");
    }
    let reopened = open_store(&database_path);
    assert!(matches!(
        reopened.load_snapshot(&original.node_id),
        Err(StoreError::Codec(MessageError::Malformed(_)))
    ));
}

#[test]
fn non_canonical_stored_payloads_are_rejected_on_load() {
    let original = sample_update();
    let directory = tempfile::tempdir().expect("temp directory");
    let database_path = directory.path().join("non-canonical.sqlite");
    {
        let mut store = open_store(&database_path);
        store.replace_snapshot(&original).expect("store original");
    }
    let tcp_nil_payload = frame_payload(TCP_ENDPOINT_NIL_FRAME_HEX);
    let positional_service_payload = frame_payload(POSITIONAL_SERVICE_FRAME_HEX);
    for (payload, label) in [
        (tcp_nil_payload, "tcp endpoint nil"),
        (positional_service_payload, "positional service array"),
    ] {
        {
            let raw = Connection::open(&database_path).expect("open raw sqlite");
            raw.execute(
                "UPDATE directory_snapshots SET snapshot = ?1 WHERE node_id = ?2",
                rusqlite::params![payload, original.node_id],
            )
            .expect("store non-canonical payload");
        }
        let reopened = open_store(&database_path);
        let result = reopened.load_snapshot(&original.node_id);
        match label {
            "tcp endpoint nil" => assert!(
                matches!(
                    result,
                    Err(StoreError::Codec(MessageError::Validate(
                        ValidationError::UnexpectedTcpEndpoint { .. }
                    )))
                ),
                "non-canonical TCP endpoint payload must be rejected on load"
            ),
            _ => assert!(
                matches!(
                    result,
                    Err(StoreError::Codec(MessageError::InvalidShape { .. }))
                ),
                "positional service array payload must be rejected on load"
            ),
        }
    }
    {
        let mut store = open_store(&database_path);
        store
            .replace_snapshot(&original)
            .expect("canonical snapshot still stores after rejection");
        assert_eq!(
            store
                .load_snapshot(&original.node_id)
                .expect("canonical snapshot loads"),
            Some(original)
        );
    }
}

#[test]
fn snapshot_metadata_mismatch_is_rejected_on_load() {
    let original = sample_update();
    let directory = tempfile::tempdir().expect("temp directory");
    let database_path = directory.path().join("mismatch.sqlite");
    {
        let mut store = open_store(&database_path);
        store.replace_snapshot(&original).expect("store original");
    }
    {
        let raw = Connection::open(&database_path).expect("open raw sqlite");
        raw.execute(
            "UPDATE directory_snapshots SET node_name = ?1 WHERE node_id = ?2",
            rusqlite::params!["tampered", original.node_id],
        )
        .expect("tamper metadata");
    }
    let reopened = open_store(&database_path);
    assert!(matches!(
        reopened.load_snapshot(&original.node_id),
        Err(StoreError::MetadataMismatch { .. })
    ));
}
