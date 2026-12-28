//! Inner node-message encoding for persisted directory snapshots.
//!
//! Wire frames use the explicit outer envelope `nexcab.node.v1`, but persisted
//! snapshot BLOBs and their content digests use only the inner named-map
//! encoding `{type, body}`. The protocol crate owns both encodings and their
//! validation; this module exposes the persisted inner format to storage and
//! directory callers.

use nexcab_protocol::message::{
    DirectoryUpdate, MessageError, NodeMessage, decode_inner_message, encode_inner_message,
};

/// Encodes one directory update using the persisted inner `{type, body}`
/// encoding (no outer wire envelope).
pub fn encode_snapshot(update: &DirectoryUpdate) -> Result<Vec<u8>, MessageError> {
    encode_inner_message(&NodeMessage::DirectoryUpdate(update.clone()))
}

/// Decodes one persisted inner `{type, body}` node message and validates its
/// invariants.
pub fn decode_snapshot(bytes: &[u8]) -> Result<NodeMessage, MessageError> {
    decode_inner_message(bytes)
}

#[cfg(test)]
mod tests {
    use super::{decode_snapshot, encode_snapshot};
    use nexcab_protocol::message::{DirectoryUpdate, NodeMessage, decode_message, encode_message};

    fn sample() -> DirectoryUpdate {
        DirectoryUpdate {
            node_id: "a".repeat(64),
            node_name: "node-a".to_owned(),
            version: 2,
            entries: Vec::new(),
            grant_id: None,
        }
    }

    #[test]
    fn snapshot_encoding_is_inner_and_roundtrips() {
        let update = sample();
        let inner = encode_snapshot(&update).expect("encode snapshot");
        assert!(
            !inner
                .windows(b"nexcab.node.v1".len())
                .any(|window| window == b"nexcab.node.v1")
        );
        let decoded = decode_snapshot(&inner).expect("decode snapshot");
        assert_eq!(decoded, NodeMessage::DirectoryUpdate(update.clone()));
        let wire = encode_message(&NodeMessage::DirectoryUpdate(update)).expect("wire");
        assert!(decode_message(&wire).is_ok());
    }
}
